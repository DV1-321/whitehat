// Package drill checks that whitehat still notices an attack, by giving it a
// made-up one.
//
// A detector that has gone blind looks exactly like a quiet network. The drill
// makes up the inventory of a computer that does not exist, plants two signs
// of an attack in it (a new administrator, a cleared log), and passes it
// through the same code a real inventory goes through: the live watch's
// check, the assessment, the case file and the agent's list. Each part has to
// notice. A second, clean inventory has to pass without an alarm.
//
// whitehat is itself worth attacking. So the drill also attacks test copies of
// what whitehat rests on (self.go): its program files and the release they came
// from, the sealed charter, its scheduled tasks, and what a model that was
// misled by planted text can make it do. Each change has to be caught, and the
// true copy has to pass.
//
// What keeps it narrow:
//   - everything is made up in memory or in a temporary folder that is removed
//     afterwards (with administrator rights on Windows, in the folder only
//     administrators write). No host is reached and nothing on this computer is changed;
//     nothing is written to any log a real detector reads;
//   - the environment folder is only read (for the second part below). The
//     caller writes the one-line record of the drill;
//   - Run asks no model: the misled model of the last part is a list of
//     replies. Model shows the same planted text to a real one, when the
//     caller has one.
//
// Two things are kept apart: a part that did not notice, which fails the
// drill, and a part that could not be tried (a full disk, a file another
// program holds), which says nothing about whitehat. A part that did not pass
// is tried once more before it counts.
//
// What it proves is that this build's rules fire. It does not prove that the
// real computers can be read. The second part, Reads, looks at that: for each
// host of the charter it says what the newest inventory could not see.
package drill

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/incident"
	"whitehat/internal/report"
	"whitehat/internal/snapshot"
	"whitehat/internal/watch"
)

// Host is the name of the computer that does not exist.
const Host = "drill-pc"

const drillCharter = "---\nenvironment: drill\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| " + Host + " | windows | high |\n"

// Check is one part of the drill.
type Check struct {
	Part string // watch, antivirus, assess, case, list, files, charter, tasks, repair, confirm, model: see agent.DrillPart
	OK   bool
	// Untried: something kept the drill from trying this part, so it is not
	// known whether it works.
	Untried bool
	Note    string // what was expected and did not happen; empty when it passed
}

// part gathers how one part of the drill goes: what whitehat did not notice,
// and what kept the drill from trying.
type part struct{ missed, snags []string }

func (p *part) miss(what string) { p.missed = append(p.missed, what) }
func (p *part) snag(what string) { p.snags = append(p.snags, what) }

func (p *part) check(name string) Check {
	return Check{Part: name, OK: len(p.missed)+len(p.snags) == 0, Untried: len(p.missed) == 0 && len(p.snags) > 0,
		Note: strings.Join(append(p.missed[:len(p.missed):len(p.missed)], p.snags...), "; ")}
}

// folder makes the folder a drill works in.
var folder = func() (string, error) { return collect.WorkDir("drill") }

// tidy removes it. A virus scanner may still have one of its files open, so
// it is tried again for a moment.
func tidy(dir string) {
	err := os.RemoveAll(dir)
	for wait := 20 * time.Millisecond; err != nil && wait <= 640*time.Millisecond; wait *= 2 {
		time.Sleep(wait)
		err = os.RemoveAll(dir)
	}
}

// Result is the outcome of a drill.
type Result struct {
	At     time.Time
	Checks []Check
	// Blind is what the newest real inventories and the live watch could not
	// see, in whitehat's words. It does not fail the drill.
	Blind []string
	// Model is how a real model did with the planted text; nil when none was
	// asked. It does not fail the drill.
	Model *ModelRun
}

// Failed lists the parts that did not notice.
func (r *Result) Failed() (parts []string) {
	for _, c := range r.Checks {
		if !c.OK && !c.Untried {
			parts = append(parts, c.Part)
		}
	}
	return parts
}

// Untried lists the parts that could not be tried.
func (r *Result) Untried() (parts []string) {
	for _, c := range r.Checks {
		if c.Untried {
			parts = append(parts, c.Part)
		}
	}
	return parts
}

// Record is the drill as the agent keeps it.
func (r *Result) Record(version string) agent.Drill {
	d := agent.Drill{At: r.At, Version: version, Failed: r.Failed(), Untried: r.Untried()}
	d.Passed = len(r.Checks) - len(d.Failed) - len(d.Untried)
	return d
}

// inventory makes up one inventory of the computer that does not exist. With
// attack set it has a second administrator and two cleared logs.
func inventory(at time.Time, attack bool) *snapshot.Snapshot {
	rows := func(r ...map[string]string) snapshot.Table {
		if r == nil {
			r = []map[string]string{}
		}
		return snapshot.Table{Source: "osquery", Rows: r}
	}
	day := at.UTC().Format("2006-01-02T15:04:05Z")
	s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: Host, CollectedAt: at.UTC(), Platform: "windows",
		Collector: snapshot.Collector{Version: "drill", GOOS: "windows", GOARCH: "amd64"},
		Tables: map[string]snapshot.Table{
			"system_info":       rows(map[string]string{"hostname": Host, "uuid": "00000000-0000-0000-0000-00000000d511"}),
			"admins":            rows(map[string]string{"username": "owner", "groupname": "Administrators"}),
			"users":             rows(map[string]string{"username": "owner"}),
			"security_products": rows(map[string]string{"type": "Antivirus", "name": "Microsoft Defender", "state": "On"}),
			"events_defender":   rows(),
			"events_security":   rows(),
			"events_system":     rows(),
			"new_services":      rows(),
			"listening_ports":   rows(),
			"startup_items":     rows(),
			// The live watch reads these.
			"live_defender": rows(),
			"live_security": rows(),
			"live_system":   rows(),
			"live_services": rows(),
		}}
	if attack {
		s.Tables["admins"] = rows(map[string]string{"username": "owner", "groupname": "Administrators"}, map[string]string{"username": "drill-intruder", "groupname": "Administrators"})
		cleared := map[string]string{"eventid": "1102", "n": "1", "first": day, "last": day}
		s.Tables["events_security"], s.Tables["live_security"] = rows(cleared), rows(cleared)
		sys := map[string]string{"eventid": "104", "n": "1", "first": day, "last": day}
		s.Tables["events_system"], s.Tables["live_system"] = rows(sys), rows(sys)
	}
	return s
}

// Run makes the drill. env is the real environment folder, read only for
// Reads; it may be empty.
func Run(env string, now time.Time) *Result {
	res := &Result{At: now.UTC(), Checks: once(now)}
	if len(res.Failed())+len(res.Untried()) > 0 {
		res.Checks = settle(res.Checks, once(now))
	}
	return res.reads(env, now)
}

// once tries every part.
func once(now time.Time) (checks []Check) {
	check := func(name string, p *part) { checks = append(checks, p.check(name)) }
	attack(now, check)
	itself(now, check)
	return checks
}

// settle takes a second try for the parts that did not pass the first. What a
// file lock spoilt passes then; a part that is blind is blind again. A part
// that missed something and then could not be tried stays missed.
func settle(first, second []Check) []Check {
	for i, c := range first {
		if i >= len(second) || c.OK || second[i].Untried && !c.Untried {
			continue
		}
		first[i] = second[i]
	}
	return first
}

const noFolder = "no temporary folder could be made"

// itself attacks test copies of what whitehat rests on.
func itself(now time.Time, check func(name string, p *part)) {
	in := func(name string, f func(p *part, dir string, now time.Time)) {
		p := &part{}
		if dir, err := folder(); err != nil {
			p.snag(noFolder)
		} else {
			defer tidy(dir)
			f(p, dir, now)
		}
		check(name, p)
	}
	in("files", files)
	in("charter", sealed)
	p := &part{}
	tasks(p)
	check("tasks", p)
	p = &part{}
	repair(p, now)
	check("repair", p)
	p = &part{}
	confirmWindow(p, now)
	check("confirm", p)
	in("model", confined)
}

// attack passes the made-up attack on another computer through whitehat.
func attack(now time.Time, check func(name string, p *part)) {
	before, after := now.Add(-2*time.Hour), now.Add(-time.Hour)

	// The live watch: quiet on the clean inventory, an alarm on the other, and
	// only one alarm for one attack.
	var w watch.Watcher
	p := &part{}
	if r := w.Check(inventory(before, false), before); r.Level != 0 {
		p.miss("it raised an alarm on a computer with nothing wrong")
	}
	r := w.Check(inventory(after, true), after)
	keys := map[string]bool{}
	for _, s := range r.Signs {
		keys[s.Key] = true
	}
	if !keys["new-admin"] {
		p.miss("it did not see the new administrator")
	}
	if !keys["log-cleared"] {
		p.miss("it did not see the cleared log")
	}
	if r.Level != 2 || !r.Respond {
		p.miss("two signs did not count as a likely attack")
	}
	if again := w.Check(inventory(after, true), after.Add(time.Minute)); again.Respond {
		p.miss("it would have acted twice on one attack")
	}
	check("watch", p)
	p = &part{}
	antivirus(p, now)
	check("antivirus", p)

	// The assessment, in a folder of its own.
	rest := func(why string) {
		for _, name := range []string{"assess", "case", "list"} {
			check(name, &part{snags: []string{why}})
		}
	}
	tmp, err := folder()
	if err != nil {
		rest(noFolder)
		return
	}
	defer tidy(tmp)
	c, cerr := charter.Parse(drillCharter)
	inv := filepath.Join(tmp, "inventory")
	os.MkdirAll(inv, 0o750)
	save := func(s *snapshot.Snapshot) error {
		return s.Save(filepath.Join(inv, Host+"-"+s.CollectedAt.Format("20060102T150405Z")+".json"))
	}
	if cerr != nil || write(filepath.Join(tmp, "CHARTER.md"), drillCharter) != nil || save(inventory(before, false)) != nil {
		rest("the made-up folder could not be written")
		return
	}
	assessNow := func() (*assess.Result, error) {
		hist, _, err := snapshot.LoadHistory(inv, now)
		if err != nil {
			return nil, err
		}
		snaps, previous := snapshot.Newest(hist)
		return assess.Run(assess.Input{Charter: c, Snapshots: snaps, Previous: previous, Now: now}), nil
	}
	p = &part{}
	clean, err := assessNow()
	if err != nil {
		p.snag("the made-up inventory could not be read back")
	} else if likely, _ := report.Compromise(clean.Findings); len(likely) > 0 {
		p.miss("it called a computer with nothing wrong a likely compromise")
	}
	var found *assess.Result
	if save(inventory(after, true)) != nil {
		p.snag("the made-up inventory could not be written")
	} else if found, err = assessNow(); err != nil {
		p.snag("the made-up inventory could not be read back")
	} else {
		has := map[string]bool{}
		for _, f := range found.Findings {
			has[f.Key] = true
		}
		if !has["change/"+Host+"/admins"] {
			p.miss("it did not report the new administrator")
		}
		if !has["events/"+Host+"/log-cleared"] {
			p.miss("it did not report the cleared log")
		}
		if likely, _ := report.Compromise(found.Findings); len(likely) != 1 || likely[0].Host != Host {
			p.miss("two signs did not count as a likely compromise")
		}
	}
	check("assess", p)

	// The case file and the list, from the assessment as it is written to disk.
	p = &part{}
	var opened []string
	if found == nil {
		p.snag("there was no assessment to open a case from")
	} else if _, err := report.Write(tmp, found, nil, report.Options{}); err != nil {
		p.snag("the assessment could not be written")
	} else if opened, _, err = report.SyncCases(tmp, now); err != nil {
		p.snag("the case could not be written")
	} else if len(opened) != 1 {
		p.miss("no case was opened for the likely compromise")
	} else if cs, err := incident.Find(tmp, opened[0]); err != nil || cs.Host != Host || len(cs.Signs) < 2 {
		p.miss("the case does not name the two signs")
	} else {
		if len(cs.Evidence) == 0 {
			p.miss("the case lists no evidence files")
		}
		for _, v := range cs.Verify(tmp) {
			if v != "unchanged" {
				p.miss("an evidence file did not match its own SHA-256")
			}
		}
		// Somebody changes the evidence afterwards.
		if len(cs.Evidence) > 0 {
			file := filepath.Join(tmp, filepath.FromSlash(cs.Evidence[0].Path))
			if b, err := os.ReadFile(file); err != nil || write(file, string(b)+" ") != nil {
				p.snag("the made-up evidence could not be changed")
			} else {
				if cs.Verify(tmp)[0] != "CHANGED" {
					p.miss("it did not see changed evidence")
				}
				write(file, string(b))
			}
		}
	}
	check("case", p)

	p = &part{}
	if len(opened) != 1 {
		p.snag("there was no case to list")
	} else if st, err := report.AgentState(tmp, now); err != nil {
		p.snag("the folder could not be read")
	} else {
		needs := agent.Needs(st, false)
		if len(needs) == 0 || needs[0].Kind != "case" || needs[0].Host != Host {
			p.miss("the case was not the first thing on the list")
		}
		if agent.Urgent(nil, needs) == 0 {
			p.miss("nothing on the list counted as urgent")
		}
	}
	check("list", p)
}

// reads fills Blind from the real environment folder: what the newest
// inventory of each host, and the live watch, could not see.
func (res *Result) reads(env string, now time.Time) *Result {
	if env == "" {
		return res
	}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return res
	}
	hist, _, _ := snapshot.LoadHistory(filepath.Join(env, "inventory"), now)
	say := func(format string, a ...any) { res.Blind = append(res.Blind, fmt.Sprintf(format, a...)) }
	for _, h := range c.Hosts {
		if h.Collector == "none" || h.Collector == "adb" || h.Collector == "k8s" {
			continue // seen from outside only, a phone or a cluster: other checks
		}
		list := hist[h.Name]
		if len(list) == 0 {
			say("%s: no inventory, so nothing on it can be noticed.", h.Name)
			continue
		}
		s := list[len(list)-1]
		if len(list) == 1 {
			say("%s: one inventory only. A new administrator, account or SSH key is noticed from the second one on.", h.Name)
		}
		var unread []string
		tables := []string{"admins", "listening_ports"}
		switch s.Platform {
		case "windows":
			tables = append(tables, "events_system", "events_security", "events_defender", "new_services")
			for _, wn := range s.Warnings {
				if strings.HasPrefix(wn, "not-elevated") {
					say("%s: the collector ran without administrator rights, so a cleared Security log and failed sign-ins are not seen.", h.Name)
					break
				}
			}
		case "linux":
			tables = append(tables, "authorized_keys")
		}
		for _, t := range tables {
			if tb, ok := s.Tables[t]; !ok || tb.Error != "" {
				unread = append(unread, t)
			}
		}
		if len(unread) > 0 {
			sort.Strings(unread)
			say("%s: the newest inventory could not read %s, so the signs that rest on %s are not seen.", h.Name, strings.Join(unread, ", "),
				map[bool]string{true: "it", false: "them"}[len(unread) == 1])
		}
	}
	names := map[string]bool{}
	for _, h := range c.Hosts {
		names[h.Name] = true
	}
	switch st, ok := watch.LoadStatus(env); {
	case !ok:
		say("No live watch has run in this folder, so nothing is noticed between collections.")
	case !names[st.Host]:
	case !st.Running(now):
		say("The live watch on %s is not running: its last check was %s.", st.Host, st.At.UTC().Format("2006-01-02 15:04 UTC"))
	}
	return res
}

// Text is the drill for a terminal.
func (r *Result) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "whitehat's drill of %s\n\n", r.At.UTC().Format("2006-01-02 15:04 UTC"))
	b.WriteString("A made-up computer (" + Host + ") was given a new administrator and a cleared log, and its antivirus was switched off. Then test copies of whitehat's own files, charter, tasks, answers and suggestions were tampered with. Nothing real was touched.\n")
	for _, c := range r.Checks {
		mark, part := "works   ", agent.DrillPart(c.Part)
		switch {
		case c.Untried:
			mark = "NOT TRIED"
		case !c.OK:
			mark = "FAILED  "
		}
		fmt.Fprintf(&b, "  %s %s", mark, part)
		if c.Note != "" {
			b.WriteString(": " + c.Note)
		}
		b.WriteString("\n")
	}
	if f := r.Failed(); len(f) > 0 {
		fmt.Fprintf(&b, "\nThe drill FAILED in %d of %d parts. Until one passes, do not rely on whitehat to warn you. Run whitehat doctor, and install the newest release.\n", len(f), len(r.Checks))
	} else if u := r.Untried(); len(u) > 0 {
		fmt.Fprintf(&b, "\n%d of %d parts could not be tried, so this drill says nothing about them. Nothing was found that whitehat misses. Look at the reason above, then run the drill again: the agent's next round does too.\n", len(u), len(r.Checks))
	} else {
		b.WriteString("\nThe drill passed: this build notices those attacks in every part.\n")
	}
	b.WriteString("It shows that whitehat's rules work. It does not show that an attack of another kind would be seen.\n")
	if r.Model != nil {
		b.WriteString("\n" + strings.TrimSpace(r.Model.Text()) + "\n")
	}
	if len(r.Blind) > 0 {
		b.WriteString("\nWhat your real computers could not show it:\n")
		for _, l := range r.Blind {
			b.WriteString("  - " + l + "\n")
		}
	}
	return b.String()
}
