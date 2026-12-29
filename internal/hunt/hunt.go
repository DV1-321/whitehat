// Package hunt looks back over everything that is still on disk for a host:
// every retained snapshot and every live-watch alert. The other checks each
// compare two moments (the newest snapshot with the one before it; the last 30
// minutes of the live watch). An intruder who moves slowly leaves one small
// sign per day, and each of those comparisons sees one harmless-looking change.
// Hunt puts the small signs of a host on one timeline and reports when several
// different kinds fall within a week.
//
// What keeps it narrow:
//   - it only reads snapshots and alerts that already exist; it collects
//     nothing, keeps no file of its own and takes no action;
//   - the signs and their weights are a fixed list (see weights). Host data
//     never adds a sign or changes a weight;
//   - the rule is arithmetic a person can check: within any 7 days, each kind
//     of sign counts once at its weight; two or more kinds adding up to
//     Threshold make a pattern.
//
// It is a rule over changes between snapshots, not a detector of malware. It
// sees only what the collector records, only as often as someone collects, and
// only as far back as the charter's log_retention_days keeps snapshots.
package hunt

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"whitehat/internal/decoy"
	"whitehat/internal/drift"
	"whitehat/internal/snapshot"
)

const (
	// Window is how far apart signs may be and still count together.
	Window = 7 * 24 * time.Hour
	// Threshold is the score at which different signs become a pattern.
	Threshold = 5
	// Strong is the score at which a pattern is rated one step higher.
	Strong = 8
	// Recent is how long after its newest sign a pattern is still reported.
	Recent = 14 * 24 * time.Hour
)

// weights holds the fixed list of signs: what each is called and how much it
// counts. 3: a way to keep access. 2: weaker protection, or something the live
// watch saw. 1: common after installing software, telling only in company.
var weights = map[string]struct {
	w    int
	what string
}{
	"new-admin":      {3, "a new administrator"},
	"new-ssh-key":    {3, "a new SSH login key"},
	"temp-listener":  {3, "a program listening on the network from a temporary folder"},
	"came-and-went":  {3, "an account or login key that appeared and was removed again"},
	"temp-autostart": {3, "a program in a temporary folder set to start by itself"},
	"decoy":          {3, "a decoy file was changed or deleted"},
	"decoy-read":     {3, "a decoy file was read"},
	"decoy-signin":   {3, "a sign-in attempt on the decoy account, or the account enabled or changed"},
	"new-autostart":  {1, "a new program set to start by itself"},
	"protection":     {2, "a protection setting changed or went away"},
	"whitehat-job":   {2, "one of whitehat's own jobs was changed, switched off or removed from under it"},
	"av-handover":    {1, "another antivirus was installed and took over from Microsoft Defender"},
	"watch":          {2, "a warning from the live watch"},
	"new-account":    {1, "a new local account"},
	"new-listener":   {1, "a new port open to other machines"},
	"new-service":    {1, "a new service"},
	"firewall-allow": {1, "a new firewall rule that lets traffic in"},
	"went-blind":     {1, "something the collector could read before and cannot read now"},
}

// protectionTables are the tables whose change or disappearance means a
// protection is not what it was.
var protectionTables = map[string]bool{
	"security_center": true, "security_products": true, "firewall_profiles": true,
	"kernel_guard": true, "uac_settings": true, "secureboot": true, "bitlocker": true, "disk_encryption": true,
	"sip_config": true, "mac_firewall": true,
}

// autostartProgram names, for each table of programs that start by
// themselves, the column that holds the program.
var autostartProgram = map[string]string{"startup_items": "path", "launch_items": "program", "scheduled_tasks": "action", "crontab": "command"}

// Sign is one sign of a live-watch alert.
type Sign struct {
	Key    string
	What   string
	Detail string
}

// Alert is a live-watch alert, in the shape this package needs.
type Alert struct {
	At    time.Time
	Host  string
	Level int
	Signs []Sign
}

// Signal is one small sign on a host's timeline.
type Signal struct {
	At     time.Time `json:"at"` // when it was first visible: the snapshot that shows it, or the alert
	Kind   string    `json:"kind"`
	Weight int       `json:"weight"`
	What   string    `json:"what"`
	Detail string    `json:"detail,omitempty"`
	// Since is the snapshot before the one that shows the sign: the change
	// happened between Since and At. Zero for a live-watch alert.
	Since time.Time `json:"since,omitempty"`
	// Items are the things the sign is about, in full (Detail shows the first
	// few).
	Items []string `json:"items,omitempty"`
	// Times counts the same live-watch warning given again on the same day;
	// Last is when it was given last.
	Times int       `json:"times,omitempty"`
	Last  time.Time `json:"last,omitempty"`
	// Source is the snapshot that shows the sign; nil for a live-watch alert.
	Source *snapshot.Snapshot `json:"-"`
}

// Pattern is a week in which different kinds of sign add up.
type Pattern struct {
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Score   int       `json:"score"`
	Kinds   []string  `json:"kinds"`
	Signals []Signal  `json:"signals"`
}

// Strong reports whether the pattern reaches the higher rating.
func (p *Pattern) Strong() bool { return p.Score >= Strong }

// HostReport is the look-back for one host.
type HostReport struct {
	Host      string    `json:"host"`
	Snapshots int       `json:"snapshots"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	Signals   []Signal  `json:"signals"`
	// Pattern is the highest-scoring week that reaches Threshold, or nil.
	Pattern *Pattern `json:"pattern,omitempty"`
	// Current is true when the pattern's newest sign is no older than Recent.
	Current bool `json:"current"`
}

// Options for Analyze.
type Options struct {
	Now time.Time
	// Temp reports whether a program path is in a temporary or shared folder.
	// Nil: no path counts as temporary.
	Temp func(path string) bool
	// Scanner reports whether a program path is a known virus scanner or
	// indexer, whose reads of a decoy file are not a sign. Nil: none is.
	Scanner func(path string) bool
}

// Analyze builds the timeline of every host in history (snapshots oldest
// first, as snapshot.LoadHistory returns them) and looks for a pattern.
func Analyze(history map[string][]*snapshot.Snapshot, alerts []Alert, opt Options) map[string]*HostReport {
	out := map[string]*HostReport{}
	for host, list := range history {
		if len(list) == 0 {
			continue
		}
		rep := &HostReport{Host: host, Snapshots: len(list), First: list[0].CollectedAt, Last: list[len(list)-1].CollectedAt}
		rep.Signals = fromSnapshots(list, opt)
		out[host] = rep
	}
	// The same warning given again on the same day is one sign, given so many
	// times. The live watch looks again every few minutes, and one event can
	// be seen twice.
	type place struct {
		rep *HostReport
		i   int
	}
	again := map[string]place{}
	alerts = append([]Alert(nil), alerts...)
	sort.SliceStable(alerts, func(i, j int) bool { return alerts[i].At.Before(alerts[j].At) })
	for _, a := range alerts {
		rep := out[a.Host]
		if rep == nil {
			rep = &HostReport{Host: a.Host}
			out[a.Host] = rep
		}
		for _, sg := range a.Signs {
			detail := sg.What
			if sg.Detail != "" {
				detail += " (" + sg.Detail + ")"
			}
			k := a.Host + "\x00" + sg.Key + "\x00" + detail + "\x00" + a.At.UTC().Format("2006-01-02")
			if p, ok := again[k]; ok {
				s := &p.rep.Signals[p.i]
				s.Times++
				s.Last = a.At
				continue
			}
			// Each kind of watch sign is its own kind here: two different
			// warnings days apart are two different signs.
			rep.Signals = append(rep.Signals, Signal{At: a.At, Kind: "watch:" + sg.Key, Weight: weights["watch"].w, What: weights["watch"].what, Detail: detail, Items: []string{detail}, Times: 1})
			again[k] = place{rep, len(rep.Signals) - 1}
		}
	}
	for _, rep := range out {
		sort.SliceStable(rep.Signals, func(i, j int) bool {
			a, b := rep.Signals[i], rep.Signals[j]
			if !a.At.Equal(b.At) {
				return a.At.Before(b.At)
			}
			if a.Kind != b.Kind {
				return a.Kind < b.Kind
			}
			return a.Detail < b.Detail
		})
		rep.Pattern = best(rep.Signals)
		rep.Current = rep.Pattern != nil && !opt.Now.IsZero() && opt.Now.Sub(rep.Pattern.To) <= Recent
	}
	return out
}

// fromSnapshots turns the differences between each snapshot and the one
// before it into signals.
func fromSnapshots(list []*snapshot.Snapshot, opt Options) []Signal {
	var out []Signal
	// appeared remembers accounts and keys that were added during the history,
	// so a later removal can be recognised as "came and went".
	appeared := map[string]time.Time{}
	// A snapshot taken without administrator rights sees less than one taken
	// with them, so comparing the two would report everything the first could
	// not read as new. Each snapshot is therefore compared with the newest
	// earlier one taken with the same rights.
	last := map[bool]*snapshot.Snapshot{}
	// What each earlier snapshot of the same rights, from the same computer,
	// held, so that a listener, a rule or a program set to start by itself
	// that was there before and comes back is not counted as new again
	// (Sightings.Before).
	type chain struct {
		elevated bool
		uuid     string
	}
	sights := map[chain]*Sightings{}
	sightsOf := func(s *snapshot.Snapshot) *Sightings {
		k := chain{s.Elevated(), s.First("system_info")["uuid"]}
		if sights[k] == nil {
			sights[k] = NewSightings()
		}
		return sights[k]
	}
	for _, cur := range list {
		group := cur.Elevated()
		prev := last[group]
		if prev == nil {
			last[group] = cur
			sightsOf(cur).Add(cur)
			continue
		}
		if !cur.CollectedAt.After(prev.CollectedAt) || cur.SHA256 != "" && cur.SHA256 == prev.SHA256 {
			continue // a second copy of the same snapshot
		}
		last[group] = cur
		add := func(kind string, details []string) {
			if details = uniqSorted(details); len(details) == 0 {
				return
			}
			w := weights[kind]
			out = append(out, Signal{At: cur.CollectedAt, Since: prev.CollectedAt, Kind: kind, Weight: w.w, What: w.what, Detail: limit(details), Items: details, Source: cur})
		}
		changes, _ := drift.Compare(prev, cur)
		p := &pass{prev: prev, cur: cur, opt: opt, seen: sightsOf(cur), by: map[string][]string{},
			handover: handover(changes)}
		by := p.by
		// The decoy account (whitehat decoy account) is the owner's own and
		// is not counted as a new account.
		decoyAccount := decoy.AccountIn(cur.Rows("decoys"))
		for _, c := range changes {
			id := c.Table + "\x00" + c.Subject
			switch {
			case c.Table == "users" && c.Kind == "added" && decoyAccount != "" && strings.EqualFold(c.Subject, decoyAccount):
			case c.Table == "admins" && c.Kind == "added":
				by["new-admin"] = append(by["new-admin"], c.Subject)
				appeared[id] = cur.CollectedAt
			case c.Table == "users" && c.Kind == "added":
				by["new-account"] = append(by["new-account"], c.Subject)
				appeared[id] = cur.CollectedAt
			case c.Table == "authorized_keys" && c.Kind == "added":
				by["new-ssh-key"] = append(by["new-ssh-key"], c.Subject)
				appeared[id] = cur.CollectedAt
			case (c.Table == "admins" || c.Table == "users" || c.Table == "authorized_keys") && c.Kind == "removed":
				if at, ok := appeared[id]; ok {
					by["came-and-went"] = append(by["came-and-went"], fmt.Sprintf("%s (%s; first seen %s)", c.Subject, c.Table, at.Format("2006-01-02")))
					delete(appeared, id)
				}
			case c.Table == "ssh_server_files" && c.Kind != "removed" && strings.HasSuffix(strings.ToLower(c.Subject), "administrators_authorized_keys"):
				by["new-ssh-key"] = append(by["new-ssh-key"], c.Subject+" ("+c.Kind+")")
			case c.Table == "listening_ports" && c.Kind != "removed":
				p.listener(c)
			case autostartProgram[c.Table] != "" && c.Kind != "removed":
				p.autostart(c)
			case c.Table == "services" && c.Kind == "added" && ownJob(cur, c.Row["id"]):
				// whitehat starts with this computer now
			case c.Table == "services" && c.Kind == "added":
				by["new-service"] = append(by["new-service"], c.Subject)
			case c.Table == "firewall_rules" && c.Kind != "removed":
				p.firewall(c)
			case protectionTables[c.Table] && c.Kind != "added":
				p.protection(c)
			}
		}
		by["whitehat-job"] = ownJobsChanged(prev, cur)
		// Decoys that were as planted in the previous snapshot and are not now.
		was := map[string]bool{}
		for _, row := range prev.Rows("decoys") {
			was[row["path"]] = row["status"] != "intact"
		}
		for _, row := range cur.Rows("decoys") {
			if row["kind"] != "" && row["kind"] != decoy.KindFile {
				continue // the decoy account and the audit note are not files
			}
			if row["status"] != "intact" && !was[row["path"]] {
				by["decoy"] = append(by["decoy"], row["path"]+" ("+row["status"]+")")
			}
		}
		// Decoy reads and sign-ins on the decoy account that this snapshot
		// holds and the previous one did not. Each snapshot looks 30 days
		// back, so the same event is in many of them; it counts once, at the
		// first snapshot that shows it.
		seen := map[string]bool{}
		for _, table := range []string{"decoy_reads", "decoy_signins"} {
			for _, row := range prev.Rows(table) {
				seen[table+"\x00"+eventID(row)] = true
			}
		}
		for _, row := range cur.Rows("decoy_reads") {
			if row["marker"] != "" || seen["decoy_reads\x00"+eventID(row)] || opt.Scanner != nil && opt.Scanner(row["program"]) {
				continue
			}
			program := row["program"]
			if program == "" {
				program = "a program Windows did not name"
			}
			by["decoy-read"] = append(by["decoy-read"], row["path"]+" read by "+program)
		}
		for _, row := range cur.Rows("decoy_signins") {
			if row["marker"] != "" || seen["decoy_signins\x00"+eventID(row)] || !signInEvents[row["eventid"]] {
				continue
			}
			line := row["account"] + ": event " + row["eventid"]
			if row["source"] != "" {
				line += " from " + row["source"]
			}
			by["decoy-signin"] = append(by["decoy-signin"], line)
		}
		// Tables the same collector version read last time and cannot read now.
		if prev.Collector.Version == cur.Collector.Version {
			for name := range prev.Tables {
				if t, ok := cur.Tables[name]; prev.Has(name) && ok && t.Error != "" {
					by["went-blind"] = append(by["went-blind"], name)
				}
			}
		}
		kinds := make([]string, 0, len(by))
		for k := range by {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		for _, k := range kinds {
			add(k, by[k])
		}
		sightsOf(cur).Add(cur)
	}
	return out
}

// signInEvents are the Security events the collector reads for the decoy
// account (collect.DecoySignInEvents).
var signInEvents = map[string]bool{"4624": true, "4625": true, "4648": true, "4722": true, "4724": true, "4738": true}

// eventID identifies one decoy event across snapshots: when, what, and who.
func eventID(row map[string]string) string {
	return strings.Join([]string{row["datetime"], row["eventid"], row["path"], row["program"], row["pid"], row["source"]}, "\x00")
}

// uniqSorted sorts a list and drops repeats.
func uniqSorted(items []string) []string {
	sort.Strings(items)
	out := items[:0]
	for i, s := range items {
		if i == 0 || s != items[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// score adds up a set of signals: each kind counts once, at its weight.
func score(signals []Signal) (total int, kinds []string) {
	seen := map[string]int{}
	for _, s := range signals {
		if s.Weight > seen[s.Kind] {
			seen[s.Kind] = s.Weight
		}
	}
	for k, w := range seen {
		total += w
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return total, kinds
}

// best returns the highest-scoring window that reaches Threshold with at
// least two kinds of sign; of equal scores, the latest. Signals are sorted by
// time.
func best(signals []Signal) *Pattern {
	var top *Pattern
	for i := range signals {
		j := i
		for j < len(signals) && signals[j].At.Sub(signals[i].At) <= Window {
			j++
		}
		part := signals[i:j]
		total, kinds := score(part)
		if total < Threshold || len(kinds) < 2 {
			continue
		}
		if top == nil || total >= top.Score {
			top = &Pattern{From: part[0].At, To: part[len(part)-1].At, Score: total, Kinds: kinds, Signals: append([]Signal(nil), part...)}
		}
	}
	return top
}

func limit(items []string) string {
	if len(items) > 5 {
		items = append(items[:5:5], fmt.Sprintf("and %d more", len(items)-5))
	}
	return strings.Join(items, "; ")
}

// Line renders a signal as one line of plain text.
func (s Signal) Line() string {
	when := s.At.Format("2006-01-02")
	if !s.Since.IsZero() && s.Since.Format("2006-01-02") != when {
		when = "between " + s.Since.Format("2006-01-02") + " and " + when
	}
	line := fmt.Sprintf("%s: %s (counts %d)", when, s.What, s.Weight)
	if s.Detail != "" {
		line += ": " + s.Detail
	}
	if s.Times > 1 {
		line += fmt.Sprintf(" (%d times that day, first at %s, last at %s UTC)", s.Times, s.At.UTC().Format("15:04"), s.Last.UTC().Format("15:04"))
	}
	return line
}
