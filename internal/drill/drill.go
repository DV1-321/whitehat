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
//     afterwards. No host is reached and nothing on this computer is changed;
//     nothing is written to any log a real detector reads;
//   - the environment folder is only read (for the second part below). The
//     caller writes the one-line record of the drill;
//   - Run asks no model: the misled model of the last part is a list of
//     replies. Model shows the same planted text to a real one, when the
//     caller has one.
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
	Part string // watch, assess, case, list, files, charter, tasks, model: see agent.DrillPart
	OK   bool
	Note string // what was expected and did not happen; empty when it passed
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
		if !c.OK {
			parts = append(parts, c.Part)
		}
	}
	return parts
}

// Record is the drill as the agent keeps it.
func (r *Result) Record(version string) agent.Drill {
	d := agent.Drill{At: r.At, Version: version, Failed: r.Failed()}
	d.Passed = len(r.Checks) - len(d.Failed)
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
	res := &Result{At: now.UTC()}
	check := func(part string, problems []string) {
		res.Checks = append(res.Checks, Check{Part: part, OK: len(problems) == 0, Note: strings.Join(problems, "; ")})
	}
	attack(now, check)
	itself(now, check)
	return res.reads(env, now)
}

// itself attacks test copies of what whitehat rests on.
func itself(now time.Time, check func(part string, problems []string)) {
	in := func(part string, f func(dir string, now time.Time) []string) {
		dir, err := os.MkdirTemp("", "whitehat-drill-")
		if err != nil {
			check(part, []string{"no temporary folder could be made"})
			return
		}
		defer os.RemoveAll(dir)
		check(part, f(dir, now))
	}
	in("files", files)
	in("charter", sealed)
	check("tasks", tasks())
	in("model", confined)
}

// attack passes the made-up attack on another computer through whitehat.
func attack(now time.Time, check func(part string, problems []string)) {
	before, after := now.Add(-2*time.Hour), now.Add(-time.Hour)

	// The live watch: quiet on the clean inventory, an alarm on the other, and
	// only one alarm for one attack.
	var w watch.Watcher
	var p []string
	if r := w.Check(inventory(before, false), before); r.Level != 0 {
		p = append(p, "it raised an alarm on a computer with nothing wrong")
	}
	r := w.Check(inventory(after, true), after)
	keys := map[string]bool{}
	for _, s := range r.Signs {
		keys[s.Key] = true
	}
	if !keys["new-admin"] {
		p = append(p, "it did not see the new administrator")
	}
	if !keys["log-cleared"] {
		p = append(p, "it did not see the cleared log")
	}
	if r.Level != 2 || !r.Respond {
		p = append(p, "two signs did not count as a likely attack")
	}
	if again := w.Check(inventory(after, true), after.Add(time.Minute)); again.Respond {
		p = append(p, "it would have acted twice on one attack")
	}
	check("watch", p)

	// The assessment, in a folder of its own.
	tmp, err := os.MkdirTemp("", "whitehat-drill-")
	if err != nil {
		for _, part := range []string{"assess", "case", "list"} {
			check(part, []string{"no temporary folder could be made"})
		}
		return
	}
	defer os.RemoveAll(tmp)
	c, cerr := charter.Parse(drillCharter)
	inv := filepath.Join(tmp, "inventory")
	os.MkdirAll(inv, 0o750)
	save := func(s *snapshot.Snapshot) error {
		return s.Save(filepath.Join(inv, Host+"-"+s.CollectedAt.Format("20060102T150405Z")+".json"))
	}
	if cerr != nil || os.WriteFile(filepath.Join(tmp, "CHARTER.md"), []byte(drillCharter), 0o640) != nil || save(inventory(before, false)) != nil {
		for _, part := range []string{"assess", "case", "list"} {
			check(part, []string{"the made-up folder could not be written"})
		}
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
	p = nil
	clean, err := assessNow()
	if err != nil {
		p = append(p, "the made-up inventory could not be read back")
	} else if likely, _ := report.Compromise(clean.Findings); len(likely) > 0 {
		p = append(p, "it called a computer with nothing wrong a likely compromise")
	}
	var found *assess.Result
	if save(inventory(after, true)) != nil {
		p = append(p, "the made-up inventory could not be written")
	} else if found, err = assessNow(); err != nil {
		p = append(p, "the made-up inventory could not be read back")
	} else {
		has := map[string]bool{}
		for _, f := range found.Findings {
			has[f.Key] = true
		}
		if !has["change/"+Host+"/admins"] {
			p = append(p, "it did not report the new administrator")
		}
		if !has["events/"+Host+"/log-cleared"] {
			p = append(p, "it did not report the cleared log")
		}
		if likely, _ := report.Compromise(found.Findings); len(likely) != 1 || likely[0].Host != Host {
			p = append(p, "two signs did not count as a likely compromise")
		}
	}
	check("assess", p)

	// The case file and the list, from the assessment as it is written to disk.
	p = nil
	var opened []string
	if found == nil {
		p = append(p, "there was no assessment to open a case from")
	} else if _, err := report.Write(tmp, found, nil, report.Options{}); err != nil {
		p = append(p, "the assessment could not be written")
	} else if opened, _, err = report.SyncCases(tmp, now); err != nil || len(opened) != 1 {
		p = append(p, "no case was opened for the likely compromise")
	} else if cs, err := incident.Find(tmp, opened[0]); err != nil || cs.Host != Host || len(cs.Signs) < 2 {
		p = append(p, "the case does not name the two signs")
	} else {
		if len(cs.Evidence) == 0 {
			p = append(p, "the case lists no evidence files")
		}
		for _, v := range cs.Verify(tmp) {
			if v != "unchanged" {
				p = append(p, "an evidence file did not match its own SHA-256")
			}
		}
		// Somebody changes the evidence afterwards.
		if len(cs.Evidence) > 0 {
			file := filepath.Join(tmp, filepath.FromSlash(cs.Evidence[0].Path))
			if b, err := os.ReadFile(file); err != nil || os.WriteFile(file, append(b, ' '), 0o640) != nil {
				p = append(p, "the made-up evidence could not be changed")
			} else {
				if cs.Verify(tmp)[0] != "CHANGED" {
					p = append(p, "it did not see changed evidence")
				}
				os.WriteFile(file, b, 0o640)
			}
		}
	}
	check("case", p)

	p = nil
	if len(opened) != 1 {
		p = append(p, "there was no case to list")
	} else if st, err := report.AgentState(tmp, now); err != nil {
		p = append(p, "the folder could not be read")
	} else {
		needs := agent.Needs(st, false)
		if len(needs) == 0 || needs[0].Kind != "case" || needs[0].Host != Host {
			p = append(p, "the case was not the first thing on the list")
		}
		if agent.Urgent(nil, needs) == 0 {
			p = append(p, "nothing on the list counted as urgent")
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
	b.WriteString("A made-up computer (" + Host + ") was given a new administrator and a cleared log. Then test copies of whitehat's own files, charter, tasks and suggestions were tampered with. Nothing real was touched.\n")
	for _, c := range r.Checks {
		mark, part := "works   ", agent.DrillPart(c.Part)
		if !c.OK {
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
