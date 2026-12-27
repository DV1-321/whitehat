package report

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/brief"
	"whitehat/internal/charter"
	"whitehat/internal/decide"
	"whitehat/internal/feeds"
	"whitehat/internal/fix"
	"whitehat/internal/health"
	"whitehat/internal/isolate"
	"whitehat/internal/notify"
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
	reach := agent.LoadReach(env)
	for _, h := range c.Hosts {
		ah := agent.Host{Name: h.Name, OS: h.OS, Collector: h.Collector, Local: h.Name == local, Reach: reach[h.Name]}
		// Only a Windows host with its own whitehat and an ssh value can be
		// read or put right from here.
		if away := !ah.Local && h.OS == "windows" && h.Collector == "osquery" && remediate.ValidDest(h.SSH); away {
			ah.Reads, ah.Fixes = c.Rules.ReadsHosts(), c.Rules.RemoteAlone()
		}
		if sn := snaps[h.Name]; sn != nil {
			ah.Collected, ah.ReadBy = sn.CollectedAt, feeds.Clean(sn.Collector.Version)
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
	s.Alone = aloneNotes(env, c, local, snaps, now)
	// What each other host's own whitehat wrote about itself into its
	// inventory. This computer's is read by the caller, which can look at the
	// task list; an inventory older than two days says nothing about now.
	for _, h := range c.Hosts {
		sn := snaps[h.Name]
		if h.Name == local || sn == nil || !sn.Has(health.Table) || now.Sub(sn.CollectedAt) > aloneWatched {
			continue
		}
		if lines := health.Remote(sn.Rows(health.Table), sn.CollectedAt); len(lines) > 0 {
			s.Self = append(s.Self, agent.SelfNote{Host: h.Name, Lines: lines, AsOf: sn.CollectedAt, Weak: health.Weak(lines), Escalates: health.Escalates(lines)})
		}
	}
	s.NotifyOn = c.Rules.Notifications == "urgent"
	_, s.NotifySet = notify.Load(env)
	if l, ok := notify.LastSent(env); ok && !l.OK {
		s.NotifyFailed = l.At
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
	s.Exposed = watchExposed(env, names, now, agent.ExposedFor)
	s.WatchGapHost, s.WatchGaps = watchGaps(env, names, now)
	s.SleepOff = agent.FillCauses(env, s.WatchGaps)
	lookState(&s, env, names, snaps)
	s.Habits = agent.HabitChanges(env, names, now)
	if seen, ok := agent.SeenCharter(env); ok {
		s.Charter, s.CharterSince = agent.CharterChanges(seen.Terms, agent.TermsOf(c)), seen.At
	}
	if d, ok := agent.LastDrill(env); ok {
		for _, part := range d.Failed {
			if w := agent.DrillPart(part); w != "" {
				s.DrillFailed, s.DrillAt = append(s.DrillFailed, w), d.At
			}
		}
	}
	for _, f := range Followups(env, local, now) {
		s.Follow = append(s.Follow, agent.Follow{Host: f.Host, Title: f.Title, State: f.State, Key: f.Key})
		for i := range s.Hosts {
			if s.Hosts[i].Name == f.Host && f.State == "waiting" && f.FixedAt.After(s.Hosts[i].Unconfirmed) {
				s.Hosts[i].Unconfirmed = f.FixedAt
			}
		}
	}
	// This computer is read again after a fix by the task that acts alone,
	// which has the administrator rights reading it needs.
	for i := range s.Hosts {
		if s.Hosts[i].Local {
			s.Hosts[i].Confirms = c.Rules.CollectsAlone() && s.AloneOn
		}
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
	s.Inquiries = inquiryNotes(env, open, decided, now)
	// A fix the owner took back is not whitehat's to make again, and not a
	// thing it reminds them of: the finding stays on the page and says so.
	took := loadTaken(env, local)
	taken := func(f assess.Finding) bool { _, all, _ := took.of(f.Host, f.Fixes); return all }
	for _, f := range open {
		if len(f.Fixes) > 0 && sevOrder[f.Severity] <= sevOrder["medium"] && !taken(f) {
			s.Fixable++
		}
	}
	s.FixesAlone, s.Tried = c.Rules.FixesFindings(), agent.MaxTries
	if s.FixesAlone {
		// What whitehat applies by itself, picked as the fixer picks it
		// (fix.Batch.Alone): a finding it has stopped trying, one whose fix the
		// run that keeps the protections takes care of, and one the charter
		// does not let it reach are not counted.
		tries := agent.LoadTries(env)
		s.Fixable = 0
		// What it leaves: a fixable finding that is neither applied alone nor
		// kept right by the run that keeps the protections waits for the owner.
		leaves := map[string]bool{}
		for _, f := range open {
			if len(f.Fixes) > 0 && sevOrder[f.Severity] <= sevOrder["medium"] && !tries.Stuck(f.Host, f.Key) && !taken(f) {
				leaves[agent.TryID(f.Host, f.Key)] = true // one it gave up on has its own item
			}
		}
		if b, err := FixAll(env, now); err == nil {
			for _, p := range b.Do {
				if p.KeptAlone(c.Rules.AutoAlso) {
					delete(leaves, agent.TryID(p.Host.Name, p.Finding.Key))
				}
			}
			for _, p := range b.Alone(c) {
				delete(leaves, agent.TryID(p.Host.Name, p.Finding.Key))
				switch {
				case tries.Stuck(p.Host.Name, p.Finding.Key), took.plan(p):
				case tries.Due(p.Host.Name, p.Finding.Key, now):
					s.Fixable++
				default:
					s.Later++
				}
			}
		}
		s.Waiting = len(leaves)
		for _, f := range open {
			if tries.Stuck(f.Host, f.Key) && !taken(f) {
				s.Stuck = append(s.Stuck, agent.Follow{Host: f.Host, Title: f.Title, Key: f.Key})
			}
		}
	}
	for _, f := range SetAside(env, now) {
		s.Alike = append(s.Alike, agent.Follow{Host: f.Host, Title: f.Title, Key: f.Key})
	}
	likely, _ := Compromise(open)
	for _, a := range likely {
		s.Likely = append(s.Likely, a.Host)
	}
	if seen, ok := agent.SeenKEV(env); ok {
		s.Exploited = agent.NewKEV(seen, openKEV(open, names), now)
	}
	return s, nil
}

// triedWords says what whitehat's own tries to fix a finding by itself came
// to (finding_fixes: alone), for the finding on the overview; "" when it has
// not tried. still says whether the charter still lets it try (triesAlone).
// What the fix answered is the host's words, kept in the note.
func triedWords(tries agent.Tries, f assess.Finding, still bool) string {
	x, ok := tries[agent.TryID(f.Host, f.Key)]
	if !ok || x.N <= 0 {
		return ""
	}
	times := fmt.Sprintf("%d times", x.N)
	if x.N == 1 {
		times = "once"
	}
	s := "whitehat tried its fix by itself " + times + ", the last time at " + x.Last.UTC().Format("2006-01-02 15:04 UTC")
	switch {
	case x.N >= agent.MaxTries:
		s += ", and has stopped trying: this one is yours."
	case !still:
		s += ". The charter no longer lets it fix this by itself, so it does not try again."
	default:
		s += ", and tries again later."
	}
	if x.Said == "" {
		return s + " What the fix answered then was not kept; Fix this shows it."
	}
	return s + " The fix answered: " + x.Said
}

// triesAlone says whether the charter lets whitehat try the fix of f by
// itself: finding_fixes: alone, on another host only with remote_fixes:
// alone; or, for a port of this computer nobody uses, unused_ports: close.
func triesAlone(c *charter.Charter, local string, f assess.Finding) bool {
	switch {
	case c == nil:
		return false
	case local != "" && f.Host == local && strings.HasPrefix(f.Key, "unused/"+local+"/port-tcp-") && c.Rules.ClosesUnused():
		return true
	}
	return c.Rules.FixesFindings() && ((local != "" && f.Host == local) || c.Rules.RemoteAlone())
}

// aloneWatched is how far back the record of acting alone is read for the
// agent's list. After that an entry leaves the list by itself.
const aloneWatched = 48 * time.Hour

// aloneNotes reads the record of acting alone for the agent's list: this
// computer's own log, and for every other host the rows its own whitehat put
// in its inventory. Nothing here reaches a host. Per host and protection only
// the newest entry counts, so one that failed and then took is not listed.
func aloneNotes(env string, c *charter.Charter, local string, snaps map[string]*snapshot.Snapshot, now time.Time) []agent.AloneNote {
	var out []agent.AloneNote
	note := func(host string, acts []remediate.Act, asOf time.Time) {
		seen := map[string]bool{}
		var again, failed, updates, down []string
		for _, a := range acts { // newest first
			if seen[a.Control.ID] {
				continue
			}
			seen[a.Control.ID] = true
			switch {
			case a.Down:
				down = append(down, a.Control.Title)
			case !a.Fixed && a.Control.Repeats:
				updates = append(updates, a.Control.Title)
			case !a.Fixed:
				failed = append(failed, a.Control.Title)
			case a.Again:
				again = append(again, a.Control.Title)
			}
		}
		if len(again) > 0 {
			out = append(out, agent.AloneNote{Host: host, Kind: "again", Titles: again, AsOf: asOf})
		}
		if len(failed) > 0 {
			out = append(out, agent.AloneNote{Host: host, Kind: "failed", Titles: failed, AsOf: asOf})
		}
		if len(updates) > 0 {
			out = append(out, agent.AloneNote{Host: host, Kind: "update-failed", Titles: updates, AsOf: asOf})
		}
		if len(down) > 0 {
			out = append(out, agent.AloneNote{Host: host, Kind: "update-down", Titles: down, AsOf: asOf})
		}
	}
	since := now.Add(-aloneWatched)
	// This folder's log: this computer's changes, and those made from here on
	// another host (remote_fixes: alone), each under the host it was made on.
	by, order := map[string][]remediate.Act{}, []string{}
	for _, a := range remediate.Alone(env, since) {
		host := a.Host
		if host == "" {
			host = local
		}
		if host == "" {
			host = "this computer"
		}
		if _, ok := by[host]; !ok {
			order = append(order, host)
		}
		by[host] = append(by[host], a)
	}
	for _, host := range order {
		note(host, by[host], time.Time{})
	}
	for _, h := range c.Hosts {
		sn := snaps[h.Name]
		if h.Name == local || sn == nil || !sn.Has(remediate.AloneTable) {
			continue
		}
		rem := remediate.FromRows(h.Name, sn.Rows(remediate.AloneTable), since)
		note(h.Name, rem.Acts, sn.CollectedAt)
		if rem.Allowed && (!rem.HasRun || sn.CollectedAt.Sub(rem.Run.At) > aloneQuiet) {
			out = append(out, agent.AloneNote{Host: h.Name, Kind: "silent", AsOf: sn.CollectedAt})
		}
	}
	return out
}

// openKEV lists, for each host of the charter, the CVEs of its open findings
// that CISA lists as used in attacks.
func openKEV(open []assess.Finding, hosts map[string]bool) map[string][]string {
	out := map[string][]string{}
	seen := map[string]bool{}
	for _, f := range open {
		for _, c := range f.KEV {
			if hosts[f.Host] && agent.ValidCVE(c) && !seen[f.Host+" "+c] {
				seen[f.Host+" "+c] = true
				out[f.Host] = append(out[f.Host], c)
			}
		}
	}
	return out
}

// SyncExploited is the round's note of which open weaknesses are on CISA's
// list of those used in attacks, so the next rounds can say which are new
// there (internal/agent, exploited.go). It writes that one note.
func SyncExploited(env string, now time.Time) error {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return err
	}
	open, _, _, err := Open(env, now)
	if err != nil {
		return nil // no assessment yet: nothing to note
	}
	names := map[string]bool{}
	for _, h := range c.Hosts {
		names[h.Name] = true
	}
	return agent.NoteKEV(env, openKEV(open, names), now)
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
	// Following are the questions it keeps looking into by itself.
	Following []string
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
	v.Following = agent.Following(st)
	if !v.Ran && len(v.Needs) == 0 && len(v.Following) == 0 {
		return nil
	}
	return v
}
