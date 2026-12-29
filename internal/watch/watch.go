// Package watch is whitehat's live mode: a loop that re-checks the computer it
// runs on every minute, warns when signs of an attack appear, and can cut the
// network by itself if the charter says so.
//
// What keeps it narrow:
//   - it watches only the computer it runs on, and only a host named in the
//     charter; it holds no credentials and opens no port;
//   - each check runs a small fixed set of read-only osquery queries
//     (collect.LivePack) through the same hardened one-shot shell as a
//     collection;
//   - the signs are a fixed list (see Check). Host data never chooses or
//     shapes an action;
//   - one sign is logged as a warning. Two or more different signs within 30
//     minutes are treated as a likely attack: a message box, and, only when
//     the charter says emergency_isolation: auto, the emergency stop
//     (internal/isolate), which a person undoes with "whitehat isolate -undo";
//   - three signs are tripwires: a decoy file that was read (decoy-read), a
//     sign-in attempt on the decoy account (decoy-signin), and a connection
//     with an address a list of known attacker addresses names (bad-address).
//     Nothing legitimate causes them, so one of them alone is an alarm: the
//     message box and the message to the owner, once per sign in 30 minutes.
//     A tripwire alone never cuts the network. It counts as one sign like any
//     other, and the network is cut only under the rule above: two or more
//     different signs, and the charter saying auto;
//   - with containment: auto, the one address of a bad-address sign is blocked
//     at this computer's firewall (internal/contain), once per address while
//     the watch runs. Nothing else is ever blocked by the watch;
//   - a connection from an address in a range of hijacked networks (not a
//     botnet's command server, which stays the tripwire whichever way it
//     came) to a port this computer has offered
//     since the watch started, or for longer than Window, is somebody on the
//     internet reaching a service here, which every computer that offers one
//     sees each day: scanners. It is no sign and is not blocked (scanners
//     would use up the few blocks that are kept for this computer's own
//     contacts). The status keeps such addresses for a day, by port, so that
//     the round can say the port is open to the internet. A port that started
//     listening less than Window ago is no such service yet: a listed address
//     on it is the tripwire as before;
//   - the account of the weekly alarm test (internal/alarmtest) is written
//     down as seen and is no sign;
//   - the charter is read again at the moment of acting, so switching auto off
//     takes effect without restarting the watch.
//
// It is a rule over a few log events and settings, checked once a minute. It
// is not an antivirus or an intrusion detection system: an attack that leaves
// none of these signs is not seen, and someone with administrator rights on
// the computer can stop the watch. "whitehat doctor" reports a watch that has
// gone quiet.
package watch

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/feeds"
	"whitehat/internal/safefile"
	"whitehat/internal/snapshot"
	"whitehat/internal/wording"
)

const (
	// StatusName is the heartbeat, rewritten after every check.
	StatusName = "watch-status.json"
	// AlertsName is the append-only record of every warning and action.
	AlertsName = "watch-alerts.jsonl"
	// FailedSignIns is how many failed sign-ins in the window count as a sign.
	FailedSignIns = 20
	// Window is how long a sign counts towards "two or more".
	Window = collect.LiveWindowMinutes * time.Minute
	// MinInterval is the shortest time between checks.
	MinInterval = 15 * time.Second
	// avOffGrace is how long no antivirus may be on, after one was, before it
	// is a sign: an antivirus that restarts as it updates itself is off for
	// less.
	avOffGrace = 3 * time.Minute
)

// Sign is one thing the watch saw that an attacker typically causes.
type Sign struct {
	Key    string `json:"key"`
	What   string `json:"what"`
	Detail string `json:"detail,omitempty"`
}

// what holds the fixed wording for each sign.
var what = map[string]string{
	"malware":        "malware was detected and an action on it failed",
	"protection-off": "antivirus protection was turned off with no other antivirus on",
	"log-cleared":    "an event log was cleared",
	"service-path":   "a service was installed from a temporary or per-user folder",
	"failed-logons":  "many failed sign-ins in a short time",
	"new-admin":      "a new administrator account appeared",
	"new-account":    "a new account appeared",
	"bad-address":    "this computer was in contact with an address on a list of known attacker addresses",
	"new-ssh-key":    "a new SSH login key appeared",
	"temp-listener":  "a program started listening on the network from a temporary folder",
	"temp-autostart": "a program in a temporary folder was set to start by itself",
	"decoy-touched":  "a decoy file was changed or deleted",
	"decoy-read":     "a decoy file was read",
	"decoy-signin":   "someone tried to sign in to the decoy account, or it was enabled or changed",
}

// tripwires are the signs that are an alarm by themselves (see the package
// comment). An alarm tells the owner; it does not cut the network.
var tripwires = map[string]bool{"decoy-read": true, "decoy-signin": true, "bad-address": true}

// What returns whitehat's fixed words for a sign, or "" for a key this
// version does not know. Readers of the alerts file use it in place of the
// words stored there, which are only as trustworthy as the file.
func What(key string) string { return what[key] }

// Result is the outcome of one check.
type Result struct {
	At    time.Time `json:"at"`
	Level int       `json:"level"` // 0 quiet, 1 one sign (warning), 2 two or more (likely attack)
	Signs []Sign    `json:"signs"`
	New   []string  `json:"new,omitempty"` // sign keys that were not there on the last check
	Notes []string  `json:"notes,omitempty"`
	// Respond is true on the check where level 2 is first reached. It is not
	// true again until every sign has gone, so the watch acts once per incident.
	Respond bool `json:"-"`
	// Alarm holds the tripwire signs to tell the owner about on this check:
	// each one when it is first seen, and again only when it is still (or
	// again) there after Window.
	Alarm []string `json:"alarm,omitempty"`
	// Drill is the alarm test's account when this check saw it.
	Drill []string `json:"drill,omitempty"`
	// Bad is the addresses of the bad-address sign, each once.
	Bad []netip.Addr `json:"-"`
	// Visits are listed addresses that reached a service of this computer
	// (see the package comment): no sign, and nothing to block.
	Visits []Visit `json:"-"`
}

// Listed is what a list of known attacker addresses says about an address.
type Listed struct {
	Words  string // which list, in a few words
	Botnet bool   // a botnet's command server, rather than a range of hijacked networks
}

// Visit is a listed address connected to a port this computer offers.
type Visit struct {
	Addr    netip.Addr
	Port    int
	Program string // the program that listens on the port; "" when unknown
}

// Watcher remembers the state at the first check, so later checks can tell
// what is new.
type Watcher struct {
	// Drill is the account of an alarm test that runs now; "" for none.
	Drill string
	// Bad says whether a list of known attacker addresses names an address,
	// and which list; nil: no list is loaded.
	Bad func(netip.Addr) (Listed, bool)
	// tried is the addresses the watch asked to block since it started.
	tried map[netip.Addr]time.Time
	// offered is since when each TCP port has listened beyond this computer;
	// zero: since before the watch started.
	offered map[string]time.Time

	base  map[string]map[string]bool // kind -> items present when the watch started
	first map[string]time.Time       // kind + item -> when it was first seen
	prev  map[string]bool
	spent bool // level 2 was reached and has not cleared yet
	// alarmed is when the owner was last told about each tripwire sign.
	alarmed map[string]time.Time
	// avOn is the antivirus products last seen on; avOff is since when none
	// has been, after avOn.
	avOn  map[string]bool
	avOff time.Time
}

// Check evaluates one live snapshot.
func (w *Watcher) Check(s *snapshot.Snapshot, now time.Time) Result {
	if w.base == nil {
		w.base, w.first = map[string]map[string]bool{}, map[string]time.Time{}
	}
	res := Result{At: now}
	add := func(key, detail string) {
		res.Signs = append(res.Signs, Sign{Key: key, What: what[key], Detail: feeds.Clean(detail)})
	}
	readable := func(table, label string) bool {
		t, ok := s.Tables[table]
		if !ok {
			return false // not asked on this platform
		}
		if t.Error != "" {
			if !contains(res.Notes, label+" could not be read") {
				res.Notes = append(res.Notes, label+" could not be read")
			}
			return false
		}
		return true
	}
	counts := func(table string, ids ...string) (n int) {
		for _, row := range s.Rows(table) {
			for _, id := range ids {
				if row["eventid"] == id {
					c, _ := strconv.Atoi(row["n"])
					n += c
				}
			}
		}
		return n
	}

	for _, warn := range s.Warnings {
		if strings.HasPrefix(warn, "not-elevated") {
			res.Notes = append(res.Notes, "the Security log and some program names are not read without administrator rights")
		}
	}

	// Events of the last 30 minutes.
	if readable("live_defender", "the Defender log") {
		// A failed action is a sign even when the detection it follows
		// came before the window.
		if failed := counts("live_defender", "1118", "1119"); failed > 0 {
			add("malware", fmt.Sprintf("%d failed actions", failed))
		}
		if off := counts("live_defender", "5001", "5010", "5012"); off > 0 {
			other := false
			for _, p := range s.Rows("security_products") {
				other = other || (strings.EqualFold(p["type"], "Antivirus") && strings.EqualFold(p["state"], "On") && !strings.Contains(strings.ToLower(p["name"]), "defender"))
			}
			if !other {
				add("protection-off", "")
			}
		}
	}
	// Other antivirus products that write their findings to the event log.
	if readable("live_antivirus", "the antivirus logs") {
		for _, t := range assess.AntivirusTallies(s.Rows("live_antivirus")) {
			if t.Failed > 0 {
				add("malware", fmt.Sprintf("%s: %d failed actions", t.Product.Name, t.Failed))
			}
		}
	}
	// Any antivirus: one was on, and for avOffGrace none has been. Defender's
	// own log speaks for Defender sooner; this is for the others, which that
	// log does not see.
	if readable("security_products", "Windows Security's antivirus list") {
		cur := map[string]bool{}
		for _, p := range s.Rows("security_products") {
			if strings.EqualFold(p["type"], "Antivirus") && strings.EqualFold(p["state"], "On") {
				cur[p["name"]] = true
			}
		}
		switch {
		case len(cur) > 0:
			w.avOn, w.avOff = cur, time.Time{}
		case len(w.avOn) == 0:
			// None on since the watch started: that is the assessment's to say.
		case w.avOff.IsZero():
			w.avOff = now
		case now.Sub(w.avOff) >= avOffGrace && !hasSign(res, "protection-off"):
			var was []string
			for n := range w.avOn {
				was = append(was, n)
			}
			sort.Strings(was)
			add("protection-off", strings.Join(was, " and ")+" no longer reports its protection on, and no antivirus is on")
		}
	}
	cleared := 0
	if readable("live_security", "the Security log (needs administrator rights)") {
		cleared += counts("live_security", "1102")
		if n := counts("live_security", "4625"); n >= FailedSignIns {
			add("failed-logons", fmt.Sprintf("%d in %d minutes", n, collect.LiveWindowMinutes))
		}
	}
	if readable("live_system", "the System log") {
		cleared += counts("live_system", "104")
	}
	if cleared > 0 {
		add("log-cleared", "")
	}
	if readable("live_services", "new services") {
		var odd []string
		for _, row := range s.Rows("live_services") {
			if name, path, ok := assess.UserFolderService(row["data"]); ok {
				odd = append(odd, name+" runs "+path)
			}
		}
		if len(odd) > 0 {
			sort.Strings(odd)
			add("service-path", limit(odd))
		}
	}

	// State that is new since the watch started.
	fresh := func(kind, table, label string, item func(map[string]string) string) []string {
		if !readable(table, label) {
			return nil
		}
		cur := map[string]bool{}
		for _, row := range s.Rows(table) {
			if v := item(row); v != "" {
				cur[v] = true
			}
		}
		if w.base[kind] == nil {
			w.base[kind] = cur
			return nil
		}
		var out []string
		for v := range cur {
			id := kind + "\x00" + v
			switch at, seen := w.first[id]; {
			case w.base[kind][v]:
			case !seen:
				w.first[id] = now
				out = append(out, v)
			case now.Sub(at) > Window:
				// It was reported and has been there for the whole window: from
				// now on it is part of the known state.
				w.base[kind][v] = true
				delete(w.first, id)
			default:
				out = append(out, v)
			}
		}
		// What was reported and is gone again is forgotten, so that it is
		// new when it comes back: an account made, removed and made again
		// an hour later must not slip into the known state unsaid.
		for id := range w.first {
			if k, v, _ := strings.Cut(id, "\x00"); k == kind && !cur[v] {
				delete(w.first, id)
			}
		}
		sort.Strings(out)
		return out
	}
	newAdmin := fresh("new-admin", "admins", "the administrators list", func(r map[string]string) string { return r["username"] })
	// On Linux and macOS an account with id 0 is root by another name: an
	// administrator, whatever group it is in or is not in.
	if s.Platform == "linux" || s.Platform == "darwin" {
		for _, u := range fresh("new-root", "users", "local accounts", func(r map[string]string) string {
			if strings.TrimSpace(r["uid"]) == "0" && r["username"] != "root" {
				return r["username"]
			}
			return ""
		}) {
			if !contains(newAdmin, u) {
				newAdmin = append(newAdmin, u)
			}
		}
		sort.Strings(newAdmin)
	}
	if len(newAdmin) > 0 {
		add("new-admin", limit(newAdmin))
	}
	// Accounts. The alarm test's own account is written down as seen and is
	// no sign; a new administrator is that sign already, not two.
	if w.Drill != "" {
		for _, r := range s.Rows("users") {
			if strings.EqualFold(r["username"], w.Drill) {
				res.Drill = append(res.Drill, w.Drill)
				break
			}
		}
	}
	if v := fresh("new-account", "users", "local accounts", func(r map[string]string) string {
		if w.Drill != "" && strings.EqualFold(r["username"], w.Drill) || !personAccount(s.Platform, r) {
			return ""
		}
		return r["username"]
	}); len(v) > 0 {
		var only []string
		for _, u := range v {
			if !contains(newAdmin, u) {
				only = append(only, u)
			}
		}
		if len(only) > 0 {
			add("new-account", limit(only))
		}
	}
	// Connections with an address on a list of known attacker addresses. A
	// connection is an event: one that was open when the watch started is a
	// sign as much as a new one.
	served := w.served(s, now)
	if w.Bad != nil && readable("connections", "open connections") {
		var hits []string
		seen := map[netip.Addr]bool{}
		visited := map[Visit]bool{}
		for _, r := range s.Rows("connections") {
			a, err := netip.ParseAddr(r["remote_address"])
			if err != nil {
				continue
			}
			a = a.Unmap()
			list, ok := w.Bad(a)
			if !ok {
				continue
			}
			if program, in := served[r["local_port"]]; in && r["protocol"] == "6" && !list.Botnet {
				port, _ := strconv.Atoi(r["local_port"])
				if v := (Visit{Addr: a, Port: port, Program: program}); !visited[v] {
					visited[v] = true
					res.Visits = append(res.Visits, v)
				}
				continue
			}
			prog := r["process"]
			if prog == "" {
				prog = "an unknown program"
			}
			hits = append(hits, a.String()+" ("+list.Words+", by "+prog+")")
			if !seen[a] {
				seen[a] = true
				res.Bad = append(res.Bad, a)
			}
		}
		if hits = distinct(hits); len(hits) > 0 {
			add("bad-address", limit(hits))
		}
	}
	if s.Platform == "linux" {
		if v := fresh("new-ssh-key", "authorized_keys", "SSH login keys", func(r map[string]string) string {
			if r["key"] == "" {
				return ""
			}
			return r["username"] + " " + r["key"]
		}); len(v) > 0 {
			add("new-ssh-key", limit(v))
		}
	}
	if v := fresh("temp-listener", "listening_ports", "listening ports", func(r map[string]string) string {
		a := r["address"]
		if !assess.RunsFromTemp(r["process_path"]) || strings.HasPrefix(a, "127.") || a == "::1" {
			return ""
		}
		return r["process_path"] + " on port " + r["port"]
	}); len(v) > 0 {
		add("temp-listener", limit(v))
	}

	// Each list is compared with its own state at the start; the sign is one.
	starts := fresh("temp-autostart", "startup_items", "startup items", func(r map[string]string) string {
		if !assess.RunsFromTemp(r["path"]) || strings.EqualFold(r["status"], "disabled") {
			return ""
		}
		return r["name"] + " runs " + r["path"]
	})
	starts = append(starts, fresh("temp-launch-item", "launch_items", "launch items", func(r map[string]string) string {
		if !assess.RunsFromTemp(r["program"]) || assess.LaunchOff(r) {
			return ""
		}
		return r["label"] + " runs " + r["program"]
	})...)
	if len(starts) > 0 {
		add("temp-autostart", limit(starts))
	}
	// Decoys already touched when the watch started are the assessment's to
	// report; the watch warns about the ones touched while it runs.
	if _, planted := s.Tables["decoys"]; planted {
		if v := fresh("decoy-touched", "decoys", "decoy files", func(r map[string]string) string {
			if r["status"] == "intact" {
				return ""
			}
			return r["path"] + " (" + r["status"] + ")"
		}); len(v) > 0 {
			add("decoy-touched", limit(v))
		}
	}

	// Tripwires: reads of a decoy file and sign-ins on the decoy account in
	// the last 30 minutes, as the collector cut them out of the Security log
	// (internal/collect, decoyevents.go). They are events, so there is no
	// state at the start to compare with: what is in the window is a sign.
	if readable("live_decoy_reads", "reads of the decoy files (needs administrator rights)") {
		var reads []string
		scans := 0
		for _, row := range s.Rows("live_decoy_reads") {
			switch {
			case row["marker"] != "":
				res.Notes = append(res.Notes, "there were more reads of files named like a decoy than one check takes; older ones in the window were not looked at")
			case assess.KnownScanner(row["program"]):
				// Virus scanners and the search indexer read every file. Their
				// reads are said and are no alarm; assess.KnownScanner says what
				// that costs.
				scans++
			default:
				reads = append(reads, assess.DecoyReadLine(row))
			}
		}
		if scans > 0 {
			res.Notes = append(res.Notes, fmt.Sprintf("reads of a decoy file by a virus scanner (Microsoft Defender, Malwarebytes) or Windows' search indexer are not counted as a sign (%d in %d minutes)", scans, collect.LiveWindowMinutes))
		}
		if reads = distinct(reads); len(reads) > 0 {
			add("decoy-read", limit(reads))
		}
	}
	if readable("live_decoy_signins", "sign-ins on the decoy account (needs administrator rights)") {
		var tries []string
		for _, row := range s.Rows("live_decoy_signins") {
			if row["marker"] != "" {
				res.Notes = append(res.Notes, "there were more sign-in events naming a decoy account than one check takes; older ones in the window were not looked at")
			} else if line := assess.DecoySignInLine(row); line != "" {
				tries = append(tries, line)
			}
		}
		if tries = distinct(tries); len(tries) > 0 {
			add("decoy-signin", limit(tries))
		}
	}

	cur := map[string]bool{}
	for _, sg := range res.Signs {
		if !w.prev[sg.Key] {
			res.New = append(res.New, sg.Key)
		}
		cur[sg.Key] = true
		if at, told := w.alarmed[sg.Key]; tripwires[sg.Key] && (!told || now.Sub(at) > Window) {
			if w.alarmed == nil {
				w.alarmed = map[string]time.Time{}
			}
			w.alarmed[sg.Key] = now
			res.Alarm = append(res.Alarm, sg.Key)
		}
	}
	w.prev = cur
	switch {
	case len(cur) >= 2:
		res.Level = 2
		res.Respond = !w.spent
		w.spent = true
	case len(cur) == 1:
		res.Level = 1
	default:
		w.spent = false
	}
	return res
}

// served returns the TCP ports this computer offers beyond itself that count
// as its services (see the package comment), each with the program behind
// it; nil when the listening ports could not be read.
func (w *Watcher) served(s *snapshot.Snapshot, now time.Time) map[string]string {
	if t, ok := s.Tables["listening_ports"]; !ok || t.Error != "" {
		return nil
	}
	start := w.offered == nil
	if start {
		w.offered = map[string]time.Time{}
	}
	out := map[string]string{}
	for _, r := range s.Rows("listening_ports") {
		port, a := r["port"], r["address"]
		if r["protocol"] != "6" || port == "" || port == "0" || strings.HasPrefix(a, "127.") || a == "::1" {
			continue
		}
		at, known := w.offered[port]
		if !known {
			if !start {
				at = now
			}
			w.offered[port] = at
		}
		if !at.IsZero() && now.Sub(at) <= Window {
			continue // listening too short a time to be a service yet
		}
		program, had := out[port]
		if p := feeds.Clean(r["process"]); !had || p != "" && (program == "" || p < program) {
			program = p
		}
		out[port] = program
	}
	return out
}

// distinct returns the different lines of items, sorted.
func distinct(items []string) []string {
	sort.Strings(items)
	var out []string
	for i, v := range items {
		if i == 0 || v != items[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// personAccount reports whether a row of the users table is an account a
// person could sign in with, rather than one a program installed for itself:
// on Linux an id from 1000 (below "nobody") or any account with a shell to
// sign in with, on macOS from 500 and no name starting with an underscore.
// On Windows every local account counts.
func personAccount(platform string, r map[string]string) bool {
	if r["username"] == "" {
		return false
	}
	uid, err := strconv.ParseInt(r["uid"], 10, 64)
	switch platform {
	case "linux":
		return err == nil && uid >= 1000 && uid < 60000 || loginShell(r["shell"])
	case "darwin":
		return err == nil && uid >= 500 && !strings.HasPrefix(r["username"], "_")
	}
	return true
}

// loginShell reports whether shell is one a person can sign in with: not
// empty, and none of those that refuse a sign-in or only do one thing.
func loginShell(shell string) bool {
	shell = strings.TrimSpace(shell)
	if shell == "" {
		return false
	}
	switch filepath.Base(shell) {
	case "nologin", "false", "true", "sync", "halt", "shutdown", "git-shell":
		return false
	}
	return true
}
func contains(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func limit(items []string) string {
	if len(items) > 5 {
		items = append(items[:5:5], fmt.Sprintf("and %d more", len(items)-5))
	}
	return strings.Join(items, "; ")
}

// Status is the heartbeat file.
type Status struct {
	At        time.Time `json:"at"`
	Started   time.Time `json:"started"`
	Host      string    `json:"host"`
	Version   string    `json:"version"`
	PID       int       `json:"pid"`
	Interval  int       `json:"interval_seconds"`
	Once      bool      `json:"single_check,omitempty"` // "watch -once": nothing keeps running
	Elevated  bool      `json:"elevated"`
	Isolation string    `json:"emergency_isolation"` // the charter's rule when last read
	Checks    int       `json:"checks"`
	Level     int       `json:"level"`
	Signs     []Sign    `json:"signs"`
	Notes     []string  `json:"notes,omitempty"`
	Error     string    `json:"error,omitempty"` // why the last check failed
	// Gaps are the times of the last seven days when no check ran for much
	// longer than the interval: the computer slept or was off, or the watch
	// was held up or stopped. Nothing looked at the computer then.
	Gaps []Gap `json:"gaps,omitempty"`
	// Reached are the ports this computer offers that listed addresses
	// reached in the last day (see the package comment).
	Reached []Reach `json:"reached,omitempty"`
}

// Reach is the listed addresses that reached one port this computer offers in
// the last day: the newest reachKeep, each with when it was last seen. Since
// is when the port was first reached; it starts again after a day without.
type Reach struct {
	Port    int       `json:"port"`
	Program string    `json:"program,omitempty"`
	Since   time.Time `json:"since"`
	From    []Seen    `json:"from"`
}

// Seen is one address and when it was last seen.
type Seen struct {
	Addr string    `json:"addr"`
	At   time.Time `json:"at"`
}

const (
	reachKeep  = 100 // addresses kept for each port
	reachPorts = 20  // ports kept
)

// Count is how many addresses reached the port in the day before now, and
// when the last did.
func (r Reach) Count(now time.Time) (n int, last time.Time) {
	for _, s := range r.From {
		if !s.At.After(now) && now.Sub(s.At) <= 24*time.Hour {
			n++
			if s.At.After(last) {
				last = s.At
			}
		}
	}
	return n, last
}

// addReach adds a check's visits to the ports reached, and drops what is older
// than a day.
func addReach(reached []Reach, visits []Visit, now time.Time) []Reach {
	var out []Reach
	at := map[int]int{}
	for _, r := range reached {
		var keep []Seen
		for _, s := range r.From {
			if !s.At.After(now) && now.Sub(s.At) <= 24*time.Hour {
				keep = append(keep, s)
			}
		}
		if len(keep) > 0 {
			r.From = keep
			at[r.Port] = len(out)
			out = append(out, r)
		}
	}
	for _, v := range visits {
		i, ok := at[v.Port]
		if !ok {
			i = len(out)
			at[v.Port] = i
			out = append(out, Reach{Port: v.Port, Since: now})
		}
		if v.Program != "" {
			out[i].Program = v.Program
		}
		addr, found := v.Addr.String(), false
		for j := range out[i].From {
			if out[i].From[j].Addr == addr {
				out[i].From[j].At, found = now, true
			}
		}
		if !found {
			out[i].From = append(out[i].From, Seen{Addr: addr, At: now})
		}
	}
	for i := range out {
		from := out[i].From
		sort.SliceStable(from, func(a, b int) bool { return from[a].At.Before(from[b].At) })
		if len(from) > reachKeep {
			out[i].From = from[len(from)-reachKeep:]
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Port < out[b].Port })
	if len(out) > reachPorts {
		out = out[:reachPorts]
	}
	return out
}

// Gap is a time without a check: the last check before it and the first after.
type Gap struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// gapAfter is how long after a check the next one may come before the time
// between counts as a gap.
func gapAfter(interval time.Duration) time.Duration {
	if d := 3 * interval; d > 5*time.Minute {
		return d
	}
	return 5 * time.Minute
}

// addGap notes a gap and drops those older than seven days; at most 50 are kept.
func addGap(gaps []Gap, from, to time.Time) []Gap {
	var out []Gap
	for _, g := range append(gaps, Gap{From: from, To: to}) {
		if to.Sub(g.To) <= 7*24*time.Hour {
			out = append(out, g)
		}
	}
	if len(out) > 50 {
		out = out[len(out)-50:]
	}
	return out
}

// Alert is one line of the alerts file.
type Alert struct {
	At     time.Time `json:"at"`
	Host   string    `json:"host"`
	Level  int       `json:"level"`
	Signs  []Sign    `json:"signs"`
	New    []string  `json:"new"`
	Alarm  []string  `json:"alarm,omitempty"` // tripwire signs the owner was told about
	Action string    `json:"action"`
}

// Options for Run. The function fields are the watch's only contact with the
// system; tests replace them.
type Options struct {
	Env      string
	Host     string // as named in the charter
	Version  string
	Interval time.Duration
	Once     bool // one check, then return
	DryRun   bool // never cut the network; say what would have been done
	Elevated bool
	Out      io.Writer
	Now      func() time.Time
	Collect  func(context.Context) (*snapshot.Snapshot, error)
	Rules    func() (charter.Rules, error)
	Isolate  func(context.Context) error
	// Notify shows a message box with fixed wording; nil: none. isolated
	// false: signs of an attack (two or more, or a decoy that was tripped)
	// and the network was not cut.
	Notify func(isolated bool)
	// Away sends the owner a message of fixed words somewhere else, when the
	// charter allows it (internal/notify); nil: none. cut: the network is
	// about to be cut.
	Away func(cut bool)
	// Record is called with every alert before anybody is told or anything is
	// done about it, so that what was seen is written down first (the
	// evidence record, internal/locker); nil: none. The alert's Action is not
	// yet known then.
	Record func(Alert)
	// Drill names the account of the weekly alarm test while one runs
	// (internal/alarmtest); nil or "": none. Saw is told when the watch saw
	// that account; nil: nobody is told.
	Drill func() string
	Saw   func(account string, at time.Time)
	// Bad says whether a list of known attacker addresses names an address,
	// and which list; nil: no list is loaded. Block is asked to block the
	// address of a bad-address sign at this computer's firewall, once per
	// address while the watch runs; it reads the charter itself and returns
	// what was done, for the record. nil: nothing is blocked.
	Bad   func(netip.Addr) (Listed, bool)
	Block func(context.Context, netip.Addr) string
	// Tally is given every check's snapshot, to note which listening ports
	// other computers use and who is an administrator (internal/usage);
	// nil: nothing is noted.
	Tally func(*snapshot.Snapshot, time.Time)
}

// Run checks until the context ends (or once).
func Run(ctx context.Context, opt Options) error {
	if opt.Interval < MinInterval {
		opt.Interval = MinInterval
	}
	w := &Watcher{Bad: opt.Bad}
	st := Status{Started: opt.Now(), Host: opt.Host, Version: opt.Version, PID: os.Getpid(), Interval: int(opt.Interval / time.Second), Once: opt.Once, Elevated: opt.Elevated}
	say := func(format string, a ...any) {
		fmt.Fprintf(opt.Out, opt.Now().Format("15:04:05")+" "+format+"\n", a...)
	}
	// A watch that starts again (a restart of the computer, a new version)
	// carries the gaps on, and the time since the watch before it counts.
	var prev time.Time
	if old, ok := LoadStatus(opt.Env); ok && old.Host == opt.Host && !old.Once && !opt.Once {
		prev, st.Gaps, st.Reached = old.At, old.Gaps, old.Reached
	}
	for {
		now := opt.Now()
		if !prev.IsZero() && now.Sub(prev) > gapAfter(opt.Interval) {
			st.Gaps = addGap(st.Gaps, prev, now)
			say("no check ran from %s to %s", prev.UTC().Format("2006-01-02 15:04"), now.UTC().Format("15:04 UTC"))
		}
		prev = now
		st.At, st.Checks, st.Error = now, st.Checks+1, ""
		if r, err := opt.Rules(); err == nil {
			st.Isolation = r.EmergencyIsolation
		}
		s, err := opt.Collect(ctx)
		if err != nil {
			st.Error = feeds.Clean(err.Error())
			say("check failed: %s", st.Error)
			if opt.Once {
				saveStatus(opt.Env, st)
				return err
			}
		} else {
			w.Drill = ""
			if opt.Drill != nil {
				w.Drill = opt.Drill()
			}
			res := w.Check(s, now)
			if opt.Tally != nil {
				opt.Tally(s, now)
			}
			st.Level, st.Signs, st.Notes = res.Level, res.Signs, res.Notes
			st.Reached = addReach(st.Reached, res.Visits, now)
			if st.Checks == 1 {
				for _, n := range res.Notes {
					say("note: %s", n)
				}
			}
			for _, acct := range res.Drill {
				say("the alarm test's account %s was seen", acct)
				if opt.Saw != nil && !opt.DryRun {
					opt.Saw(acct, now)
				}
			}
			block := w.untried(res.Bad, now)
			if len(res.New) > 0 || len(res.Alarm) > 0 || len(block) > 0 {
				a := Alert{At: now, Host: opt.Host, Level: res.Level, Signs: res.Signs, New: res.New, Alarm: res.Alarm, Action: "warning logged"}
				if opt.Record != nil && !opt.DryRun {
					opt.Record(a)
				}
				var blocked []string
				for _, addr := range block {
					switch {
					case opt.DryRun:
						blocked = append(blocked, "dry run: "+addr.String()+" would have been blocked if the charter says containment: auto")
					case opt.Block != nil:
						blocked = append(blocked, feeds.Clean(opt.Block(ctx, addr)))
					}
				}
				switch {
				case res.Respond:
					a.Action = respond(ctx, opt)
				case len(res.Alarm) > 0:
					a.Action = tripped(opt, res.Alarm)
				}
				if len(blocked) > 0 {
					a.Action += "; " + strings.Join(blocked, "; ")
				}
				for _, sg := range res.Signs {
					say("SIGN: %s%s", sg.What, paren(sg.Detail))
				}
				say("%s: %s", levelName(res.Level), a.Action)
				if err := appendAlert(opt.Env, a); err != nil {
					say("could not write %s: %v", AlertsName, err)
				}
			} else if opt.Once {
				say("%s (%d signs)", levelName(res.Level), len(res.Signs))
			}
		}
		if err := saveStatus(opt.Env, st); err != nil {
			say("could not write %s: %v", StatusName, err)
		}
		if opt.Once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(opt.Interval):
		}
	}
}

// respond is the reaction to a likely attack. It returns what was done, for
// the record.
func respond(ctx context.Context, opt Options) string {
	notify := func(isolated bool) {
		if opt.Notify != nil && !opt.DryRun {
			opt.Notify(isolated)
		}
	}
	// away tells the owner somewhere else. Before a cut, because afterwards
	// this computer reaches nothing.
	away := func(cut bool) {
		if opt.Away != nil && !opt.DryRun {
			opt.Away(cut)
		}
	}
	rules, err := opt.Rules()
	switch {
	case err != nil:
		away(false)
		notify(false)
		return "alert only: the charter could not be read (" + feeds.Clean(err.Error()) + ")"
	case rules.EmergencyIsolation != "auto":
		away(false)
		notify(false)
		return "alert only: the charter says emergency_isolation: " + rules.EmergencyIsolation
	case opt.DryRun:
		return "dry run: the network would have been cut"
	case !opt.Elevated:
		away(false)
		notify(false)
		return "alert only: the watch is not running as administrator, so it could not cut the network"
	}
	away(true)
	if err := opt.Isolate(ctx); err != nil {
		notify(false)
		return "tried to cut the network and failed: " + feeds.Clean(err.Error())
	}
	notify(true)
	return "cut this computer off the network (undo: whitehat isolate -undo)"
}

// tripped is the reaction to a tripwire sign that did not, with another sign,
// make a likely attack: the owner is told, here and away, with the same fixed
// words as for a likely attack that did not cut the network. It never calls
// Isolate, whatever the charter says: cutting the network stays with respond
// and its rule of two different signs.
func tripped(opt Options, alarm []string) string {
	what := "a decoy was tripped"
	if !contains(alarm, "decoy-read") && !contains(alarm, "decoy-signin") {
		what = "this computer was in contact with a known attacker address"
	}
	if opt.DryRun {
		return "dry run: the owner would have been told that " + what
	}
	if opt.Away != nil {
		opt.Away(false)
	}
	if opt.Notify != nil {
		opt.Notify(false)
	}
	return "alarm: " + what + " and the owner was told. The network was not cut: one sign alone never cuts it"
}

// blockAgain is how long the watch waits before it asks again for a block
// of an address it already asked for.
const blockAgain = 30 * time.Minute

// untried returns the addresses to ask a block for now, and notes them as
// asked: those not asked for yet, and those asked for a while ago that are
// still in touch. A blocked address cannot be in touch, so one that is was
// not blocked (the limit was reached, the firewall did not answer) or its
// block has run out; asking once and never again would leave it talking for
// as long as the watch runs.
func (w *Watcher) untried(addrs []netip.Addr, now time.Time) []netip.Addr {
	var out []netip.Addr
	for _, a := range addrs {
		if w.tried == nil {
			w.tried = map[netip.Addr]time.Time{}
		}
		if at, asked := w.tried[a]; !asked || now.Sub(at) >= blockAgain {
			w.tried[a] = now
			out = append(out, a)
		}
	}
	return out
}

func levelName(l int) string {
	return [...]string{"quiet", "WARNING (one sign)", "LIKELY ATTACK (two or more signs)"}[l]
}

func paren(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

func saveStatus(env string, st Status) error {
	b, _ := json.MarshalIndent(st, "", " ")
	return safefile.Write(filepath.Join(env, StatusName), append(b, '\n'), 0o640)
}

func appendAlert(env string, a Alert) error {
	f, err := safefile.Append(filepath.Join(env, AlertsName), 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	b, _ := json.Marshal(a)
	_, err = f.Write(append(b, '\n'))
	return err
}

// LoadStatus reads the heartbeat. ok is false when no watch has ever run here.
func LoadStatus(env string) (st Status, ok bool) {
	b, err := os.ReadFile(filepath.Join(env, StatusName))
	if err != nil {
		return st, false
	}
	return st, json.Unmarshal(b, &st) == nil
}

// Running reports whether the heartbeat is recent enough to believe the watch
// is alive: within three intervals, and at least two minutes.
func (st Status) Running(now time.Time) bool {
	allow := 3 * time.Duration(st.Interval) * time.Second
	if allow < 2*time.Minute {
		allow = 2 * time.Minute
	}
	return !st.Once && !st.At.IsZero() && now.Sub(st.At) <= allow
}

// Alerts returns the last n alerts, oldest first.
func Alerts(env string, n int) []Alert {
	f, err := os.Open(filepath.Join(env, AlertsName))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Alert
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var a Alert
		if json.Unmarshal(sc.Bytes(), &a) == nil {
			if out = append(out, a); len(out) > n {
				out = out[1:]
			}
		}
	}
	// A read error ends the list early; what was read is still worth showing.
	_ = sc.Err()
	return out
}

// PrintStatus says whether the watch is alive and lists its recent alerts.
func PrintStatus(w io.Writer, env string, now time.Time) {
	st, ok := LoadStatus(env)
	const stamp = "2006-01-02 15:04:05 UTC"
	switch {
	case !ok:
		fmt.Fprintln(w, "The live watch has never run for this environment.")
	case st.Running(now):
		fmt.Fprintf(w, "The live watch is running on %s (every %d seconds, %d checks since %s).\n", st.Host, st.Interval, st.Checks, st.Started.UTC().Format(stamp))
	default:
		fmt.Fprintf(w, "The live watch is NOT running. Its last check on %s was at %s.\n", st.Host, st.At.UTC().Format(stamp))
	}
	if ok {
		fmt.Fprintf(w, "Last check: %s. Administrator rights: %v. Charter emergency_isolation: %s.\n", levelName(st.Level), st.Elevated, st.Isolation)
		for _, sg := range st.Signs {
			fmt.Fprintf(w, "  sign: %s%s\n", sg.What, paren(sg.Detail))
		}
		for _, n := range st.Notes {
			fmt.Fprintf(w, "  not seen: %s\n", n)
		}
		if st.Error != "" {
			fmt.Fprintf(w, "  the last check failed: %s\n", st.Error)
		}
		for _, r := range st.Reached {
			n, last := r.Count(now)
			if n == 0 {
				continue
			}
			fmt.Fprintf(w, "  reached from the internet: port %d%s, by %d %s on a list of known attacker addresses in the last day, the last at %s. A port open to the internet gets that every day: it is no sign, and nothing was blocked for it.\n",
				r.Port, paren(feeds.Clean(r.Program)), n, map[bool]string{true: "address", false: "addresses"}[n == 1], last.UTC().Format(stamp))
		}
	}
	alerts := Alerts(env, 10)
	if len(alerts) == 0 {
		fmt.Fprintln(w, "\nNo alerts recorded.")
	} else {
		fmt.Fprintln(w, "\nRecent alerts (newest last):")
	}
	for _, a := range alerts {
		var parts []string
		for _, sg := range a.Signs {
			parts = append(parts, sg.What+paren(sg.Detail))
		}
		fmt.Fprintf(w, "  %s  %s  %s\n      %s\n      -> %s\n", a.At.UTC().Format(stamp), a.Host, levelName(a.Level), strings.Join(parts, "; "), a.Action)
	}
	if !ok || !st.Running(now) {
		fmt.Fprintf(w, "\nTo start it, on the computer to watch, in a window opened as administrator:\n    whitehat watch -env %s -host <its name in the charter>\n", wording.Arg(env))
	}
}

// hasSign says whether the check found the sign already.
func hasSign(r Result, key string) bool {
	for _, s := range r.Signs {
		if s.Key == key {
			return true
		}
	}
	return false
}
