package report

import (
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/brief"
	"whitehat/internal/charter"
	"whitehat/internal/decide"
	"whitehat/internal/fix"
	"whitehat/internal/isolate"
	"whitehat/internal/remediate"
	"whitehat/internal/rules"
	"whitehat/internal/snapshot"
)

// AgentState gathers what a round of the agent looks at (internal/agent) from
// the environment folder. It reads only. The age of the threat data is left
// for the caller, which knows where that data is kept.
func AgentState(env string, now time.Time) (agent.State, error) {
	s := agent.State{Now: now, Env: env}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return s, err
	}
	s.MaxAge, s.AloneOn = c.Rules.MaxSnapshotAgeDays, c.Rules.AutoActions == "safe"
	local := fix.LocalHost(env, c, now)
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(env, "inventory"), now)
	for _, h := range c.Hosts {
		ah := agent.Host{Name: h.Name, OS: h.OS, Collector: h.Collector, Local: h.Name == local}
		if sn := snaps[h.Name]; sn != nil {
			ah.Collected = sn.CollectedAt
		}
		s.Hosts = append(s.Hosts, ah)
	}
	files, _ := filepath.Glob(filepath.Join(env, "inventory", "*.json"))
	for _, f := range files {
		if st, err := os.Stat(f); err == nil && st.ModTime().After(s.Inventory) {
			s.Inventory = st.ModTime()
		}
	}
	if r, ok := remediate.LastRun(env); ok {
		s.AloneRun = r.At
	}
	s.Drafts = len(rules.Drafts(env))
	s.Cases = caseNotes(env, c, now)
	if iso := isolate.Load(env); iso.Active {
		s.Isolated = iso.At
	}
	names := map[string]bool{}
	for _, h := range c.Hosts {
		names[h.Name] = true
	}
	s.Warned, s.WatchHost, s.WatchLast, s.WatchStopped = watchNotes(env, names, now)
	if seen, ok := agent.SeenCharter(env); ok {
		s.Charter, s.CharterSince = agent.CharterChanges(seen.Terms, agent.TermsOf(c)), seen.At
	}
	for _, f := range Followups(env, local, now) {
		s.Follow = append(s.Follow, agent.Follow{Host: f.Host, Title: f.Title, State: f.State, Key: f.Key})
	}
	open, isNew, at, err := Open(env, now)
	if err != nil {
		return s, nil // no assessment yet: the rest stays empty
	}
	s.Assessed = at
	decided, _ := decide.Load(env)
	past := brief.Load(env)
	due, _ := brief.Due(open, isNew, decided, past)
	s.Due = len(due)
	qs, more := brief.Questions(open, decided, past, 0)
	s.Questions = len(qs) + more
	for _, f := range open {
		if len(f.Fixes) > 0 && sevOrder[f.Severity] <= sevOrder["medium"] {
			s.Fixable++
		}
	}
	likely, _ := Compromise(open)
	for _, a := range likely {
		s.Likely = append(s.Likely, a.Host)
	}
	return s, nil
}

// dashAgent is the agent's part of the overview: what its last round did by
// itself, and what it needs from the owner now. The list is worked out when
// the page is written, so an answered question is gone from it at once.
type dashAgent struct {
	Ran   bool   // a round is recorded
	At    string // when the last round ran
	Quiet bool   // the last round is more than a day old
	Steps []agent.Step
	Needs []agent.Need
}

func agentView(env string, now time.Time) *dashAgent {
	st, err := AgentState(env, now)
	if err != nil {
		return nil
	}
	v := &dashAgent{}
	model := false
	if r, ok := agent.Last(env); ok {
		v.Ran, v.At, v.Steps, model = true, r.At.UTC().Format("2006-01-02 15:04 UTC"), r.Steps, r.Model != ""
		v.Quiet = now.Sub(r.At) > agent.Quiet
	}
	v.Needs = agent.Needs(st, model || !v.Ran)
	if !v.Ran && len(v.Needs) == 0 {
		return nil
	}
	return v
}
