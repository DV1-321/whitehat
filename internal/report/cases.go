package report

import (
	"fmt"
	"path/filepath"
	"sort"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/decide"
	"whitehat/internal/feeds"
	"whitehat/internal/fix"
	"whitehat/internal/incident"
	"whitehat/internal/isolate"
	"whitehat/internal/snapshot"
	"whitehat/internal/watch"
)

// alertDays is how far back an alert of the live watch can open a case.
const alertDays = 7 * 24 * time.Hour

// caseView is what the cases are judged against: the newest assessment, the
// owner's answers, the live watch's record and the charter's hosts.
type caseView struct {
	env      string
	now      time.Time
	hosts    map[string]bool
	open     []assess.Finding
	decided  []decide.Decision
	likely   []HostAlert
	alerts   []watch.Alert
	hist     map[string][]*snapshot.Snapshot
	findings string // the newest assessment's findings file, relative to the folder
	facts    incident.Facts
}

func loadCaseView(env string, c *charter.Charter, now time.Time) caseView {
	v := caseView{env: env, now: now, hosts: map[string]bool{}}
	for _, h := range c.Hosts {
		v.hosts[h.Name] = true
	}
	v.facts = incident.Facts{Local: fix.LocalHost(env, c, now), Isolated: isolate.Load(env).Active, Watching: -1,
		Collected: map[string]time.Time{}, Decided: map[string]bool{}, Likely: map[string]bool{}}
	if st, ok := watch.LoadStatus(env); ok && st.Running(now) && st.Host == v.facts.Local {
		v.facts.Watching = len(st.Signs)
	}
	v.hist, _, _ = snapshot.LoadHistory(filepath.Join(env, "inventory"), now)
	for h, list := range v.hist {
		if len(list) > 0 {
			v.facts.Collected[h] = list[len(list)-1].CollectedAt
		}
	}
	v.decided, _ = decide.Load(env)
	v.alerts = watch.Alerts(env, 500)
	if open, _, at, err := Open(env, now); err == nil {
		v.open, v.facts.Assessed = open, at
		v.likely, _ = Compromise(open)
		for _, a := range v.likely {
			v.facts.Likely[a.Host] = true
		}
		for _, f := range open {
			if d := decide.Latest(v.decided, f.Key); d != nil && decide.SameEvidence(d.Evidence, f.Evidence) {
				v.facts.Decided[f.Key] = true
			}
		}
		if runs, _ := loadRuns(env, now); len(runs) > 0 {
			v.findings = "reports/" + runs[len(runs)-1].file
		}
	}
	return v
}

// signFindings returns the findings of a host that are signs of compromise,
// and whether the owner has said "I expect this" about every one of them, at
// this computer, on the evidence it rests on now.
func (v caseView) signFindings(host string) (keys []string, explained bool) {
	explained = true
	for _, f := range v.open {
		if f.Host != host || signOf(f) == "" {
			continue
		}
		keys = append(keys, f.Key)
		d := decide.Latest(v.decided, f.Key)
		explained = explained && d != nil && d.Verdict == "expected" && d.Via == "" && !d.Pending && decide.SameEvidence(d.Evidence, f.Evidence)
	}
	sort.Strings(keys)
	return keys, explained && len(keys) > 0
}

// attack returns the newest "likely attack" of the live watch on a host
// within the last week, with what the watch recorded in the day before it.
func (v caseView) attack(host string) (at time.Time, seen []incident.Seen, signs []string) {
	for _, a := range v.alerts {
		if a.Host == host && a.Level >= 2 && v.now.Sub(a.At) <= alertDays && a.At.After(at) {
			at = a.At
		}
	}
	if at.IsZero() {
		return at, nil, nil
	}
	words := map[string]bool{}
	for _, a := range v.alerts {
		if a.Host != host || a.At.After(at) || at.Sub(a.At) > 24*time.Hour {
			continue
		}
		for _, sg := range a.Signs {
			w := watch.What(sg.Key)
			if w == "" {
				continue // a sign this version does not know: its words are not whitehat's
			}
			words[w] = true
			seen = append(seen, incident.Seen{At: a.At, What: w, Detail: sg.Detail, Action: a.Action})
		}
	}
	for w := range words {
		signs = append(signs, w)
	}
	sort.Strings(signs)
	if len(seen) > 40 {
		seen = seen[len(seen)-40:]
	}
	return at, seen, signs
}

// evidence hashes the files a new case rests on: the two newest inventories
// of the host and the newest assessment's findings.
func (v caseView) evidence(host string) (out []incident.Evidence, first time.Time) {
	list := v.hist[host]
	for i := len(list) - 1; i >= 0 && i >= len(list)-2; i-- {
		if e, err := incident.Hash(v.env, "inventory/"+filepath.Base(list[i].File)); err == nil {
			out = append(out, e)
		}
	}
	if len(list) > 0 {
		first = list[len(list)-1].CollectedAt
	}
	if v.findings != "" {
		if e, err := incident.Hash(v.env, v.findings); err == nil {
			out = append(out, e)
		}
	}
	return out, first
}

// SyncCases is the round's work on the case files (internal/incident). It
// opens one for each host of the charter that shows a likely compromise (two
// or more signs of an attack, or one strong one) and has none that covers
// them, and it marks the steps of open cases that the folder shows were done.
// It writes only into cases/.
//
// A case is not opened for signs the owner has already said they expect.
func SyncCases(env string, now time.Time) (opened []string, marked int, err error) {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return nil, 0, err
	}
	v := loadCaseView(env, c, now)
	cases := incident.Load(env)
	start := func(host, source string, signs, keys []string, seen []incident.Seen, alert time.Time) error {
		nc, err := incident.New(host, source, signs, now)
		if err != nil {
			return err
		}
		var collected time.Time
		nc.Keys, nc.Seen = keys, seen
		nc.Evidence, collected = v.evidence(host)
		for _, t := range []time.Time{collected, alert} {
			if !t.IsZero() && t.Before(nc.First) {
				nc.First = t
			}
		}
		for _, s := range seen {
			if s.At.Before(nc.First) {
				nc.First = s.At
			}
		}
		if err := nc.Save(env); err != nil {
			return err
		}
		cases, opened = append(cases, *nc), append(opened, nc.ID)
		return nil
	}
	done := map[string]bool{}
	for _, a := range v.likely {
		if !v.hosts[a.Host] {
			continue
		}
		done[a.Host] = true
		keys, explained := v.signFindings(a.Host)
		at, seen, more := v.attack(a.Host)
		if explained && at.IsZero() {
			continue
		}
		signs := append(append([]string(nil), a.Signs...), more...)
		if incident.Wanted(cases, a.Host, signs, at) {
			if err := start(a.Host, "assessment", signs, keys, seen, at); err != nil {
				return opened, marked, err
			}
		}
	}
	hosts := make([]string, 0, len(v.hosts))
	for h := range v.hosts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		if done[h] {
			continue
		}
		if at, seen, signs := v.attack(h); !at.IsZero() && incident.Wanted(cases, h, signs, at) {
			if err := start(h, "watch", signs, nil, seen, at); err != nil {
				return opened, marked, err
			}
		}
	}
	for i := range cases {
		if n := len(cases[i].See(v.facts, now)); n > 0 {
			if err := cases[i].Save(env); err != nil {
				return opened, marked, err
			}
			marked += n
		}
	}
	return opened, marked, nil
}

// OpenCase starts a case because the owner asked for one.
func OpenCase(env, host, note string, now time.Time) (*incident.Case, error) {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return nil, err
	}
	if _, ok := c.Host(host); !ok {
		return nil, fmt.Errorf("host %q is not in the charter's Hosts table", host)
	}
	for _, old := range incident.Load(env) {
		if old.Host == host && old.Open() {
			return nil, fmt.Errorf("a case is already open on %s: %s", host, old.ID)
		}
	}
	v := loadCaseView(env, c, now)
	var signs []string
	for _, a := range v.likely {
		if a.Host == host {
			signs = a.Signs
		}
	}
	at, seen, more := v.attack(host)
	nc, err := incident.New(host, "you", append(append([]string(nil), signs...), more...), now)
	if err != nil {
		return nil, err
	}
	nc.Keys, _ = v.signFindings(host)
	nc.Seen = seen
	var collected time.Time
	nc.Evidence, collected = v.evidence(host)
	for _, t := range []time.Time{collected, at} {
		if !t.IsZero() && t.Before(nc.First) {
			nc.First = t
		}
	}
	nc.Note = decide.CleanNote(note)
	nc.See(v.facts, now)
	return nc, nc.Save(env)
}

// caseNotes is the open cases as the agent's list shows them, with the steps
// the folder shows as done counted in. It reads only.
func caseNotes(env string, c *charter.Charter, now time.Time) []agent.CaseNote {
	cases := incident.Load(env)
	var view *caseView
	var out []agent.CaseNote
	for i := range cases {
		cs := &cases[i]
		if !cs.Open() {
			continue
		}
		if view == nil {
			v := loadCaseView(env, c, now)
			view = &v
		}
		cs.See(view.facts, now)
		n := agent.CaseNote{ID: cs.ID, Host: cs.Host, Opened: cs.Opened}
		n.Done, n.Total = cs.Progress()
		if st, ok := cs.Next(); ok {
			n.Next = cs.Words(st.Text, env)
		}
		out = append(out, n)
	}
	return out
}

// watchNotes says what the live watch warned about in the last day, by host,
// in whitehat's fixed words, and whether a standing watch has stopped.
// watchGaps are the live watch's gaps of the last day on a host of the charter.
func watchGaps(env string, hosts map[string]bool, now time.Time) (host string, out []agent.Span) {
	st, ok := watch.LoadStatus(env)
	if !ok || !hosts[st.Host] {
		return "", nil
	}
	for _, g := range st.Gaps {
		if now.Sub(g.To) <= 24*time.Hour && !g.To.After(now) && g.To.After(g.From) {
			out = append(out, agent.Span{From: g.From, To: g.To})
		}
	}
	return st.Host, out
}

// watchExposed is the ports of the live watch's host, if the charter names it,
// that listed addresses reached from the internet in the last day, as long as
// the first of them is no older than exposedFor.
func watchExposed(env string, hosts map[string]bool, now time.Time, exposedFor time.Duration) []agent.Exposure {
	st, ok := watch.LoadStatus(env)
	if !ok || !hosts[st.Host] {
		return nil
	}
	e := agent.Exposure{Host: st.Host}
	for _, r := range st.Reached {
		n, _ := r.Count(now)
		if n == 0 || r.Since.IsZero() || r.Since.After(now) || now.Sub(r.Since) > exposedFor {
			continue
		}
		e.Ports = append(e.Ports, agent.OpenPort{Port: r.Port, Program: feeds.Clean(r.Program), Count: n, Since: r.Since})
	}
	if len(e.Ports) == 0 {
		return nil
	}
	return []agent.Exposure{e}
}

func watchNotes(env string, hosts map[string]bool, now time.Time) (warned []agent.Warn, host string, last time.Time, stopped bool) {
	by := map[string]*agent.Warn{}
	words := map[string]map[string]bool{}
	for _, a := range watch.Alerts(env, 500) {
		if !hosts[a.Host] || now.Sub(a.At) > 24*time.Hour || a.At.After(now) {
			continue
		}
		if by[a.Host] == nil {
			by[a.Host], words[a.Host] = &agent.Warn{Host: a.Host}, map[string]bool{}
		}
		by[a.Host].Count++
		for _, sg := range a.Signs {
			if w := watch.What(sg.Key); w != "" && !words[a.Host][w] {
				words[a.Host][w] = true
				by[a.Host].Signs = append(by[a.Host].Signs, w)
			}
		}
	}
	for _, w := range by {
		if len(w.Signs) == 0 {
			continue
		}
		sort.Strings(w.Signs)
		warned = append(warned, *w)
	}
	sort.Slice(warned, func(i, j int) bool { return warned[i].Host < warned[j].Host })
	if st, ok := watch.LoadStatus(env); ok && hosts[st.Host] && !st.Once && !st.At.IsZero() && !st.Running(now) {
		host, last, stopped = st.Host, st.At, true
	}
	return warned, host, last, stopped
}

// dashCase is one open case on the overview: the signs, the steps with who
// marked each, and whether the evidence files are still as they were.
type dashCase struct {
	ID, Host, Opened, From string
	Signs                  []string
	Steps                  []dashStep
	Evidence               []dashEvidence
	Done, Total            int
	Tampered               bool // an evidence file is changed or missing
}

type dashStep struct {
	ID, Text, How string
	N             int
	Done          bool
	By, At, Note  string
}

type dashEvidence struct {
	Path, SHA, State string
	Bad              bool
}

// casesView is the open cases for the overview, oldest first, and how many
// closed ones are kept. It reads only: a step the folder shows as done is
// shown as done, and written to the case by the next round.
func casesView(env string, now time.Time) (open []dashCase, closed int) {
	cases := incident.Load(env)
	if len(cases) == 0 {
		return nil, 0
	}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return nil, 0
	}
	const stamp = "2006-01-02 15:04 UTC"
	var view *caseView
	for i := range cases {
		cs := &cases[i]
		if !cs.Open() {
			closed++
			continue
		}
		if view == nil {
			v := loadCaseView(env, c, now)
			view = &v
		}
		cs.See(view.facts, now)
		d := dashCase{ID: cs.ID, Host: cs.Host, Opened: cs.Opened.UTC().Format(stamp), Signs: cs.Signs,
			From: map[string]string{"assessment": "an assessment found the signs", "watch": "the live watch saw the signs", "you": "you opened it"}[cs.Source]}
		d.Done, d.Total = cs.Progress()
		for n, st := range incident.Steps {
			ds := dashStep{ID: st.ID, N: n + 1, Text: cs.Words(st.Text, env), How: cs.Words(st.How, env)}
			for _, done := range cs.Done {
				if done.Step == st.ID {
					ds.Done, ds.By, ds.At, ds.Note = true, done.By, done.At.UTC().Format(stamp), done.Note
				}
			}
			d.Steps = append(d.Steps, ds)
		}
		state := cs.Verify(env)
		for j, e := range cs.Evidence {
			de := dashEvidence{Path: e.Path, SHA: e.SHA256, State: state[j], Bad: state[j] != "unchanged"}
			d.Tampered = d.Tampered || de.Bad
			d.Evidence = append(d.Evidence, de)
		}
		open = append(open, d)
	}
	return open, closed
}
