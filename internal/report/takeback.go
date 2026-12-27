package report

import (
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/fix"
	"whitehat/internal/remediate"
)

// Taking a fix back, on the page: the list of what there is to take back,
// each with its Undo, and what the page says about a finding whose fix was
// taken back. Undo runs "whitehat fix -undo -id" (internal/ui); the rules are
// in internal/fix, undo.go, and internal/remediate, undone.go.

// dashTake is one fix there is to take back.
type dashTake struct {
	ID, Title, Host, At string
	Alone               bool   // whitehat made it by itself; otherwise somebody asked
	Why                 string // why it cannot be taken back from here, or ""
	Ends                string // the day it ends by itself, or ""
}

// takeView lists the fixes there are to take back, newest first; what can
// only be taken back elsewhere comes last. A fix that did not hold is left
// out: something else took it back already.
func takeView(env, local string, follow []Followup) (can, cannot []dashTake) {
	back := map[string]bool{}
	name := func(host, kind, target string) string { return host + "\x00" + kind + "\x00" + target }
	for _, f := range follow {
		if f.State == "back" {
			back[name(f.Host, f.Kind, f.Target)] = true
		}
	}
	for _, t := range fix.ToTakeBack(env, local) {
		if back[name(t.Host, t.Kind, t.Target)] {
			continue
		}
		d := dashTake{ID: t.ID(), Title: t.Title, Host: t.Host, At: t.At.UTC().Format("2006-01-02 15:04 UTC"), Alone: t.Alone, Why: t.Why}
		if !t.Until.IsZero() {
			d.Ends = t.Until.UTC().Format("2006-01-02")
		}
		if t.Why == "" {
			can = append(can, d)
			continue
		}
		d.Why = strings.ToUpper(t.Why[:1]) + strings.TrimSuffix(t.Why[1:], ".") + "."
		cannot = append(cannot, d)
	}
	return can, cannot
}

// markTaken puts Undo on what whitehat did by itself and still stands, and
// says of the rest when it was taken back. What does not stand any more (a
// block whose time was up) has nothing to undo.
func (v *dashAlone) markTaken(env, local string, can []dashTake) {
	if v == nil {
		return
	}
	ids := map[string]bool{}
	for _, t := range can {
		ids[t.ID] = true
	}
	stands := map[string]bool{}
	for _, m := range remediate.Standing(env) {
		stands[m.ID()] = true
	}
	undone := remediate.LoadUndone(env)
	seen := map[string]bool{}
	for i := range v.Acts { // newest first
		a := &v.Acts[i]
		if a.Remote || a.Failed {
			continue // the record of a whitehat elsewhere, which has its own page
		}
		kind, target := "control", a.ID
		if a.Fix {
			kind, target = a.ID, a.target
		}
		id := remediate.Made{Host: a.Host, Kind: kind, Target: target}.ID()
		if at, ok := undone.At(a.Host == "" || a.Host == local, a.Host, kind, target); ok && at.After(a.at) {
			a.Taken = at.UTC().Format("2006-01-02")
			a.Undo, a.Keep = "", ""
		} else if a.Fix && (!stands[id] || seen[id]) {
			a.Undo = ""
		} else if ids[id] && !seen[id] {
			a.UndoID = id
		}
		seen[id] = true
	}
}

// takenBack says which fixes were taken back: here, by this folder's log, and
// on the other computers, by what the whitehat there last answered.
type takenBack struct {
	local  string
	undone remediate.Undone
	away   map[string][]remediate.Taken
}

func loadTaken(env, local string) takenBack {
	t := takenBack{local: local, undone: remediate.LoadUndone(env), away: map[string][]remediate.Taken{}}
	for host, r := range agent.LoadReach(env) {
		if host != local && len(r.Taken) > 0 {
			t.away[host] = remediate.StillTaken(env, host, r.Taken)
		}
	}
	return t
}

// of says when a finding's fixes were last taken back (the zero time: none
// was), whether that is every one of them, and whether it was done at the
// finding's own computer, by the whitehat there.
func (t takenBack) of(host string, fixes []assess.Fix) (last time.Time, all, there bool) {
	n := 0
	for _, fx := range fixes {
		at, ok := t.undone.At(host == t.local, host, fx.Kind, fx.Target)
		if !ok {
			if at, ok = remediate.WasTaken(t.away[host], fx.Kind, fx.Target); ok {
				there = true
			}
		}
		if !ok {
			continue
		}
		n++
		if at.After(last) {
			last = at
		}
	}
	return last, n > 0 && n == len(fixes), there
}

// plan is of for what a plan would do.
func (t takenBack) plan(p *fix.Plan) bool {
	var fixes []assess.Fix
	for _, s := range p.Steps {
		fixes = append(fixes, assess.Fix{Kind: s.Kind, Target: s.Target})
	}
	_, all, _ := t.of(p.Host.Name, fixes)
	return all
}

// words is what the finding says about it, or "".
func (t takenBack) words(f assess.Finding) string {
	at, all, there := t.of(f.Host, f.Fixes)
	if at.IsZero() {
		return ""
	}
	day, left := at.UTC().Format("2006-01-02"), "leaves it that way"
	s := "You took whitehat's fix back on " + day
	switch {
	case !all && there:
		s, left = "Part of whitehat's fix was taken back on "+f.Host+" on "+day, "leaves that part as it is"
	case !all:
		s, left = "You took part of whitehat's fix back on "+day, "leaves that part as it is"
	case there:
		s = "whitehat's fix was taken back on " + f.Host + " on " + day
	}
	return s + ", so whitehat " + left + ". Fix this makes it again. If it should stay this way, press \"I expect this\": then it leaves this list."
}
