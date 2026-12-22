package assess

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/usage"
)

// Ports and administrator accounts that nobody uses: what nobody uses is
// only a way in for somebody else.
//
// A port is unused when the live watch, which keeps a record of the
// connections to this computer's listening ports (internal/usage), saw none
// from another computer for 30 days, on at least unusedDays different days.
// The kept inventories are searched as well. The record is kept on the
// computer itself, so the finding is made only by the assessment that runs
// there.
//
// An administrator account is unused when it did not sign in for 30 days:
// on Windows by when its profile was last loaded and unloaded, on Linux and
// macOS by the system's sign-in log, which can tell that only on a computer
// that has not been restarted for 30 days (a session ends with a restart,
// and the log does not say when it ended otherwise).

const (
	unusedFor    = 30 * 24 * time.Hour
	unusedDays   = 14   // different days the watch saw a port listening
	unusedChecks = 1440 // checks that saw it: a day's worth at one a minute
	unusedMost   = 12   // ports with a finding of their own, per host
)

// wayIn are the ports that give a way into the computer itself; an unused one
// is worth closing more than another.
var wayIn = map[int]string{
	22: "SSH", 23: "Telnet", 135: "Windows remote procedure calls", 139: "Windows file sharing (NetBIOS)", 445: "Windows file sharing",
	3389: "Remote Desktop", 5900: "VNC", 5985: "remote PowerShell (WinRM)", 5986: "remote PowerShell (WinRM)",
}

// windowsOwn are the ports of wayIn that Windows itself opens on every
// computer beside 445: an unused one is a small matter next to that.
var windowsOwn = map[int]bool{135: true, 139: true}

// unusedPort is one port nobody used.
type unusedPort struct {
	usage.Port
	addr, proc, path, why string
	sev                   string
}

// unusedPorts gives each listening port nobody used a finding of its own.
func (r *run) unusedPorts(h charter.Host, s *snapshot.Snapshot) {
	l := r.in.PortUse
	if l == nil || !strings.EqualFold(l.Host, h.Name) || !s.Has("listening_ports") {
		return
	}
	const name = "ports nobody uses"
	now := r.in.Now
	switch {
	case now.Sub(l.At) > 2*24*time.Hour:
		r.check(h.Name, name, "skip", "the live watch last noted who connects to which port on "+l.At.UTC().Format("2006-01-02")+"; it keeps that record only while it runs")
		return
	case now.Sub(l.Since) < unusedFor:
		r.check(h.Name, name, "skip", "the live watch has noted who connects to which port since "+l.Since.UTC().Format("2006-01-02")+"; whitehat calls a port unused only after 30 days of that")
		return
	}
	closed := map[int]bool{}
	for _, p := range r.in.Closed {
		closed[p] = true
	}
	lastIn := r.inboundKept(h, s)
	var unused []unusedPort
	var shut []string
	seen := map[int]bool{}
	for _, row := range s.Rows("listening_ports") {
		port, err := strconv.Atoi(row["port"])
		if row["protocol"] != "6" || err != nil || seen[port] || usage.Loopback(row["address"]) || usage.Dynamic(port, s.Platform) || ownProcess(row["process"]) {
			continue
		}
		if exp, ok := r.in.Charter.Expected(h.Name, port, "tcp"); ok && bindAllows(exp.Bind, addrScope(row["address"])) {
			continue
		}
		seen[port] = true
		if closed[port] {
			shut = append(shut, strconv.Itoa(port))
			continue
		}
		p, ok := l.Find(port)
		if !ok || now.Sub(p.First) < unusedFor || p.Days < unusedDays || p.Checks < unusedChecks {
			continue
		}
		if (!p.Used.IsZero() && now.Sub(p.Used) < unusedFor) || (!lastIn[port].IsZero() && now.Sub(lastIn[port]) < unusedFor) {
			continue
		}
		u := unusedPort{Port: p, addr: row["address"], proc: nonEmpty(strings.TrimSpace(row["process"]), p.Process), path: row["process_path"], sev: "low"}
		if w, ok := wayIn[port]; ok {
			u.why, u.sev = w, "medium"
			// Every Windows computer listens on these from the day it is set
			// up, whether anyone shares a folder or not, beside port 445,
			// which is the one file sharing is reached by today and keeps
			// its weight. Three findings of weight for one cause on every
			// new computer would bury the ones that matter.
			if s.Platform == "windows" && windowsOwn[port] {
				u.sev = "low"
			}
		} else if rk, ok := riskyPorts["tcp/"+strconv.Itoa(port)]; ok {
			u.why, u.sev = rk.name, maxSev("low", lowerSev(rk.sev))
		}
		unused = append(unused, u)
	}
	sort.Slice(unused, func(i, j int) bool {
		if sevRank[unused[i].sev] != sevRank[unused[j].sev] {
			return sevRank[unused[i].sev] > sevRank[unused[j].sev]
		}
		return unused[i].Port.Port < unused[j].Port.Port
	})
	note := ""
	if len(shut) > 0 {
		note = "; closed to other computers by whitehat: " + strings.Join(shut, ", ")
	}
	if len(unused) == 0 {
		r.check(h.Name, name, "pass", fmt.Sprintf("every port listening for other computers had a connection from one in the last 30 days, is too new to tell, or is expected (the live watch has looked since %s)%s", l.Since.UTC().Format("2006-01-02"), note))
		return
	}
	ev := r.evidence(Evidence{
		ID: "port-use:" + h.Name, Kind: "record",
		Summary: fmt.Sprintf("the live watch's record of the connections to the listening ports of %s: %s since %s", h.Name, plural(l.Checks, "check", "checks"), l.Since.UTC().Format("2006-01-02")),
		Source:  l.File, Retrieved: l.At.UTC().Format(time.RFC3339),
	})
	lpEv := r.snapEv(s, "listening_ports")
	var ports []string
	for i, u := range unused {
		ports = append(ports, strconv.Itoa(u.Port.Port))
		if i < unusedMost {
			r.add(r.unusedPortFinding(h, s, u, []string{lpEv, ev, "charter:expected-listeners"}))
		}
	}
	if len(unused) > unusedMost {
		note += fmt.Sprintf("; %d more without a finding of their own", len(unused)-unusedMost)
	}
	r.check(h.Name, name, "fail", "nobody connected to "+plural(len(unused), "port", "ports")+" for 30 days: "+strings.Join(ports, ", ")+note)
}

// unusedPortFinding is the finding for one port nobody used.
func (r *run) unusedPortFinding(h charter.Host, s *snapshot.Snapshot, u unusedPort, ev []string) Finding {
	port := u.Port.Port
	proc := u.proc
	if proc == "" {
		proc = "a program whitehat could not name"
	}
	what := ""
	if u.why != "" {
		what = " Port " + strconv.Itoa(port) + " is " + u.why + "."
	}
	last := "No other computer connected to it while the watch looked."
	if !u.Used.IsZero() {
		last = "The last connection from another computer the watch saw was on " + u.Used.UTC().Format("2006-01-02") + ", from " + u.From + "."
	}
	detail := fmt.Sprintf("%s listens on TCP port %d of %s for other computers (on %s).%s whitehat's live watch looked at the connections to %s about once a minute since %s, on %d different days, and saw none to this port from another computer in the last 30 days. %s "+
		"A port that nobody uses is only a way in for somebody else. A very short connection between two looks can be missed, and the firewall may already turn some computers away; closing the port makes sure.",
		upFirst(proc), port, h.Name, u.addr, what, h.Name, u.First.UTC().Format("2006-01-02"), u.Days, last)
	f := Finding{
		Key:  fmt.Sprintf("unused/%s/port-tcp-%d", h.Name, port),
		Host: h.Name, Category: "exposure", Severity: bump(u.sev, h.Criticality, "high"),
		Title:    fmt.Sprintf("Nobody has connected to port %d (%s) on %s for 30 days", port, firstN(proc, 40), h.Name),
		Detail:   detail,
		Evidence: ev,
		Facts: map[string]string{"port": strconv.Itoa(port), "process": u.proc, "process_path": u.path, "address": u.addr,
			"watched_since": u.First.UTC().Format("2006-01-02"), "days": strconv.Itoa(u.Days), "last_used": dateOr(u.Used), "last_from": u.From},
		Substance: []string{fmt.Sprintf("nobody connected to TCP port %d on %s for 30 days", port, h.Name)},
	}
	keep := "If you need it, answer \"I expect this\", or list the port in the charter's expected listeners: whitehat then leaves it open."
	switch s.Platform {
	case "windows", "linux":
		f.Recommendation = "Press Fix this: whitehat adds one firewall rule of its own that turns away new connections from other computers to port " + strconv.Itoa(port) + ". " +
			"Programs on " + h.Name + " itself can still use it, " + proc + " keeps running, and Undo removes the rule. " + keep
		if r.in.Charter.Rules.ClosesUnused() {
			f.Recommendation += " The charter says unused_ports: close, so whitehat closes it by itself within the hour."
		}
		f.Fixes = []Fix{{"port-close", "tcp/" + strconv.Itoa(port)}}
	default:
		f.Recommendation = "whitehat cannot close a port on this system by itself. Turn the service off where it is set up: on a Mac, in System Settings > General > Sharing, or in the settings of the program that listens. " + keep
	}
	return f
}

// inboundKept returns, per port, the last time a kept inventory of the host,
// up to 30 days back, recorded a connection to it from another computer.
func (r *run) inboundKept(h charter.Host, s *snapshot.Snapshot) map[int]time.Time {
	out := map[int]time.Time{}
	snaps := append([]*snapshot.Snapshot{s}, r.in.History[h.Name]...)
	for _, sn := range snaps {
		if sn == nil || !sn.Has("connections") || r.in.Now.Sub(sn.CollectedAt) > unusedFor {
			continue
		}
		for port := range usage.Inbound(sn) {
			if sn.CollectedAt.After(out[port]) {
				out[port] = sn.CollectedAt
			}
		}
	}
	return out
}

// ownProcess says whether a listener is whitehat's own: its page, or its
// decoy port.
func ownProcess(proc string) bool {
	p := strings.ToLower(strings.TrimSpace(proc))
	return p == "whitehat" || p == "whitehat.exe"
}

func dateOr(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}

// adminName is an account name whitehat will name in a finding's key and
// act on (as internal/admins accepts them).
var adminName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// adminUse is what is known of when one administrator account was last used.
type adminUse struct {
	name    string
	builtin bool
	last    time.Time // the last sign-in or use; zero: none known
	never   bool      // no sign-in at all, as far as the records reach
	open    bool      // it may be signed in now
	unknown bool      // the records say nothing either way
}

// unusedAdmins finds accounts in an administrators group that nobody used
// for 30 days, while another administrator account was used in that time.
func (r *run) unusedAdmins(h charter.Host, s *snapshot.Snapshot) {
	if !s.Has("admins") {
		return
	}
	const name = "administrators nobody uses"
	now := r.in.Now
	var accts []adminUse
	var since string // how far back the records tell, in words
	switch s.Platform {
	case "windows":
		if !s.Has("profile_loads") {
			return
		}
		accts, since = windowsAdminUse(s), "by when Windows last loaded each account's profile"
	case "linux", "darwin":
		if !s.Has("signins") || !s.Has("uptime") {
			return
		}
		boot, ok := bootTime(s)
		if !ok {
			return
		}
		if now.Sub(boot) < unusedFor {
			r.check(h.Name, name, "skip", "the sign-in log can tell an account unused for 30 days only on a computer that ran that long without a restart; "+h.Name+" last started on "+boot.UTC().Format("2006-01-02"))
			return
		}
		accts, since = unixAdminUse(s, boot), "by the sign-in log, with no restart since "+boot.UTC().Format("2006-01-02")
	default:
		return
	}
	decoyAcct := strings.ToLower(decoyAccountOf(s))
	used := 0
	for _, a := range accts {
		if !a.builtin && (a.open || (!a.last.IsZero() && now.Sub(a.last) < unusedFor)) {
			used++
		}
	}
	var idle []adminUse
	for _, a := range accts {
		switch {
		case a.builtin || a.open || a.unknown || strings.ToLower(a.name) == decoyAcct || !adminName.MatchString(a.name):
			continue
		case !a.last.IsZero() && now.Sub(a.last) < unusedFor:
			continue
		case a.never && !r.adminFor(h, a.name, now):
			continue // too new to tell
		}
		idle = append(idle, a)
	}
	switch {
	case len(idle) == 0:
		r.check(h.Name, name, "pass", plural(len(accts), "administrator account", "administrator accounts")+"; none unused for 30 days ("+since+")")
		return
	case used == 0:
		r.check(h.Name, name, "skip", "no administrator account was used in the last 30 days ("+since+"), so whitehat suggests taking none of them away")
		return
	}
	var names []string
	for _, a := range idle {
		names = append(names, a.name)
		r.add(r.unusedAdminFinding(h, s, a))
	}
	r.check(h.Name, name, "fail", "not used for 30 days: "+strings.Join(names, ", ")+" ("+since+")")
}

// unusedAdminFinding is the finding for one administrator account nobody used.
func (r *run) unusedAdminFinding(h charter.Host, s *snapshot.Snapshot, a adminUse) Finding {
	when := "has not signed in to " + h.Name + " since " + a.last.UTC().Format("2006-01-02")
	if a.never {
		when = "has never signed in to " + h.Name + ", as far as the records reach"
	}
	how := "Windows notes when it last loaded and unloaded each account's profile, which it does when the account signs in, and when a service or a scheduled task runs as it."
	if s.Platform != "windows" {
		how = "The system's sign-in log shows no session of it since " + h.Name + " last started, more than 30 days ago. Commands run with sudo, and jobs started by cron, do not show in that log."
	}
	ev := []string{r.snapEv(s, "admins")}
	if s.Platform == "windows" {
		ev = append(ev, r.snapEv(s, "profile_loads"))
	} else {
		ev = append(ev, r.snapEv(s, "signins"), r.snapEv(s, "uptime"))
	}
	return Finding{
		Key:  "unused/" + h.Name + "/admin-" + strings.ToLower(a.name),
		Host: h.Name, Category: "access", Severity: bump("medium", h.Criticality, "high"),
		Title: fmt.Sprintf("The administrator account %s %s for 30 days", a.name, map[bool]string{true: "has never been used", false: "has not been used"}[a.never]),
		Detail: fmt.Sprintf("%s is an administrator of %s and %s. %s Another administrator account was used in that time. An administrator account nobody uses is one more password that can be guessed or stolen, with full control of the computer, and nobody would notice it being used.",
			a.name, h.Name, when, how),
		Recommendation: "If nobody needs " + a.name + " to be an administrator, press Fix this: whitehat takes it out of the administrators group. The account itself, its files and its password stay as they are; it can still sign in, without administrator rights. " +
			"If a service or a scheduled job runs as " + a.name + " and needs those rights, it stops working: Undo puts the account back in the group. " +
			"whitehat never does this to the account it runs as, to the built-in Administrator or root, or to the last other administrator. If you need it as it is, answer \"I expect this\".",
		Evidence:  ev,
		Facts:     map[string]string{"account": a.name, "last_used": dateOr(a.last), "never": strconv.FormatBool(a.never)},
		Substance: []string{"the administrator account " + strings.ToLower(a.name) + " on " + h.Name + " was not used for 30 days"},
		Fixes:     []Fix{{"admin-remove", a.name}},
	}
}

// adminFor says whether an account has been an administrator for 30 days, by
// the live watch's record or by a kept inventory.
func (r *run) adminFor(h charter.Host, name string, now time.Time) bool {
	if l := r.in.PortUse; l != nil && strings.EqualFold(l.Host, h.Name) {
		if t := l.AdminSince(name); !t.IsZero() && now.Sub(t) >= unusedFor {
			return true
		}
	}
	for _, sn := range r.in.History[h.Name] {
		if sn == nil || now.Sub(sn.CollectedAt) < unusedFor {
			continue
		}
		for _, row := range sn.Rows("admins") {
			if strings.EqualFold(strings.TrimSpace(row["username"]), name) {
				return true
			}
		}
	}
	return false
}

// windowsAdminUse reads, for each administrator, when Windows last loaded or
// unloaded its profile.
func windowsAdminUse(s *snapshot.Snapshot) []adminUse {
	byKey := map[string]map[string]string{}
	for _, row := range s.Rows("profile_loads") {
		k := strings.ToLower(row["key"])
		if byKey[k] == nil {
			byKey[k] = map[string]string{}
		}
		byKey[k][row["name"]] = row["data"]
	}
	byPath := map[string]map[string]string{}
	for _, v := range byKey {
		if p := strings.ToLower(strings.TrimRight(v["ProfileImagePath"], `\`)); p != "" {
			byPath[p] = v
		}
	}
	users := map[string]map[string]string{}
	for _, u := range s.Rows("users") {
		users[strings.ToLower(u["username"])] = u
	}
	var out []adminUse
	seen := map[string]bool{}
	for _, row := range s.Rows("admins") {
		n := strings.TrimSpace(row["username"])
		if n == "" || seen[strings.ToLower(n)] {
			continue
		}
		seen[strings.ToLower(n)] = true
		u := users[strings.ToLower(n)]
		a := adminUse{name: n, builtin: u["uid"] == "500"}
		if u == nil {
			a.unknown = true
			out = append(out, a)
			continue
		}
		dir := strings.ToLower(strings.TrimRight(u["directory"], `\`))
		v, ok := byPath[dir]
		switch {
		case dir == "":
			a.never = true // Windows made no profile for it: it never signed in
		case !ok:
			a.unknown = true
		default:
			load := fileTime(v["LocalProfileLoadTimeHigh"], v["LocalProfileLoadTimeLow"])
			if load.IsZero() {
				load = fileTime(v["ProfileLoadTimeHigh"], v["ProfileLoadTimeLow"])
			}
			unload := fileTime(v["LocalProfileUnloadTimeHigh"], v["LocalProfileUnloadTimeLow"])
			switch {
			case load.IsZero() && unload.IsZero():
				a.unknown = true // this Windows does not note the times
			case load.After(unload):
				a.open, a.last = true, load // loaded now: signed in, or in use by a service
			default:
				a.last = unload
			}
		}
		out = append(out, a)
	}
	return out
}

// fileTime turns the two halves of a Windows FILETIME, as the registry table
// gives them (signed 32-bit numbers in decimal, or 0x hex), into a time.
func fileTime(high, low string) time.Time {
	h, ok1 := dword(high)
	l, ok2 := dword(low)
	if !ok1 || !ok2 || (h == 0 && l == 0) {
		return time.Time{}
	}
	ft := uint64(h)<<32 | uint64(l)
	const epochDiff = 116444736000000000 // 1601-01-01 to 1970-01-01 in 100ns
	if ft <= epochDiff || ft > math.MaxInt64 {
		return time.Time{}
	}
	return time.Unix(0, int64(ft-epochDiff)*100).UTC()
}

func dword(s string) (uint32, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	if v, err := strconv.ParseInt(s, 0, 64); err == nil && v >= math.MinInt32 && v <= math.MaxUint32 {
		return uint32(v), true
	}
	return 0, false
}

// bootTime is when the computer last started, by its snapshot.
func bootTime(s *snapshot.Snapshot) (time.Time, bool) {
	sec, err := strconv.ParseInt(strings.TrimSpace(s.First("uptime")["total_seconds"]), 10, 64)
	if err != nil || sec < 0 {
		return time.Time{}, false
	}
	return s.CollectedAt.Add(-time.Duration(sec) * time.Second), true
}

// unixAdminUse reads, for each administrator, its last sign-in from the
// sign-in log. A sign-in after the last start may still be open.
func unixAdminUse(s *snapshot.Snapshot, boot time.Time) []adminUse {
	last := map[string]time.Time{}
	var logFrom time.Time
	for _, row := range s.Rows("signins") {
		t := unixTime(row["last"])
		if row["username"] == "" {
			logFrom = unixTime(row["first"])
			continue
		}
		last[strings.ToLower(row["username"])] = t
	}
	uid := map[string]int{}
	for _, u := range s.Rows("users") {
		if n, err := strconv.Atoi(u["uid"]); err == nil {
			uid[strings.ToLower(u["username"])] = n
		}
	}
	var out []adminUse
	seen := map[string]bool{}
	for _, row := range s.Rows("admins") {
		n := strings.TrimSpace(row["username"])
		k := strings.ToLower(n)
		if n == "" || seen[k] {
			continue
		}
		seen[k] = true
		id, known := uid[k]
		a := adminUse{name: n, builtin: known && id == 0}
		// macOS keeps its own service accounts in the admin group.
		if s.Platform == "darwin" && (strings.HasPrefix(n, "_") || (known && id < 500)) {
			a.builtin = true
		}
		t, ok := last[k]
		switch {
		case ok && !t.Before(boot):
			a.open, a.last = true, t
		case ok:
			a.last = t
		case !logFrom.IsZero() && logFrom.Before(boot):
			a.never = true
		default:
			a.unknown = true // the log does not reach back to the last start
		}
		out = append(out, a)
	}
	return out
}

func unixTime(s string) time.Time {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || v <= 0 {
		return time.Time{}
	}
	return time.Unix(v, 0).UTC()
}
