package fix

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/remediate"
)

// Taking a fix back: the Undo button of the page, and "whitehat fix -undo".
//
// A fix that stands is named by its place in whitehat's own log
// (remediate.Made.ID), never by a finding: the finding went away with the
// fix, and two findings may have asked for the same one. On this computer it
// is the owner's to take back under every setting of the charter: a rule says
// what whitehat may begin, not what a person may put back as it was.
//
// What was taken back stays so (remediate.Undone): acting alone and "Fix all"
// leave it out until somebody presses Fix this on it again.

// madeRe is what the name of a standing fix looks like.
var madeRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// ValidMade reports whether s can be the name of a fix whitehat made.
func ValidMade(s string) bool { return madeRe.MatchString(s) }

// Takeable is one fix there is to take back, and why it cannot be done from
// here; Why is "" when it can.
type Takeable struct {
	remediate.Made
	Host string // the charter's name of the computer it was made on
	Why  string
	Plan *Plan // nil when it cannot be done from here
}

// ToTakeBack lists every fix of whitehat's own that still stands and that it
// knows how to reverse, newest first. An update that was installed, and a
// protection that stays on until its owner switches it off in Windows, are
// not among them.
func ToTakeBack(env, local string) []Takeable {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return nil
	}
	var out []Takeable
	for _, m := range remediate.Standing(env) {
		if !IsNative(m.Kind) && !remediate.Undoable(m.Kind, m.Target) {
			continue
		}
		t := Takeable{Made: m, Host: m.Host}
		if t.Host == "" {
			t.Host = local
		}
		if p, err := planMade(env, c, m, local); err != nil {
			t.Why = err.Error()
		} else if p.Blocked != "" {
			t.Why = p.Blocked
		} else {
			t.Plan = p
		}
		out = append(out, t)
	}
	return out
}

// ForMade builds the plan for taking back the fix id names. local is the
// charter host this computer is.
func ForMade(env, id, local string) (*Plan, error) {
	if !ValidMade(id) {
		return nil, fmt.Errorf("%q is not the name of a fix", id)
	}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return nil, err
	}
	for _, m := range remediate.Standing(env) {
		if m.ID() == id {
			return planMade(env, c, m, local)
		}
	}
	return nil, fmt.Errorf("%s shows no fix of that name that still stands. It may have been taken back already", remediate.LogWords)
}

// planMade is the plan for taking m back: one step, on the host it was made
// on.
func planMade(env string, c *charter.Charter, m remediate.Made, local string) (*Plan, error) {
	host := m.Host
	if host == "" {
		host = local // an entry that names no host is about this computer
	}
	h, ok := c.Host(host)
	if !ok {
		if host == "" {
			host = "a computer the log does not name"
		}
		return nil, fmt.Errorf("it was made on %s, which is not a host of your charter any more", host)
	}
	p := &Plan{Charter: c, env: env, Host: h, Local: h.Name == local, Dest: h.SSH, made: &m,
		Finding: assess.Finding{Key: m.Key, Host: h.Name, Title: m.Title, Fixes: []assess.Fix{{Kind: m.Kind, Target: m.Target}}}}
	p.addSteps()
	p.Blocked = p.undoBlocked()
	return p, nil
}

// undoBlocked says why the plan's fixes cannot be taken back from here, or "".
func (p *Plan) undoBlocked() string {
	h := p.Host.Name
	switch {
	case len(p.Steps) == 0:
		return "whitehat has no fix of its own here to take back."
	case p.Local:
		if p.made != nil && !p.AsYou && !p.made.Proven {
			return "whitehat's record of this fix is not where only administrators can write, so it does not take it back on the strength of it. Change it back by hand."
		}
		return ""
	case p.hasNative() || p.AsYou:
		return "It was made on " + h + " itself. Take it back there: open whitehat's page on " + h + "."
	case !p.Charter.Rules.FixesRemote():
		return "It was made on " + h + ", over your SSH access from here, and your charter no longer lets whitehat change anything there. Change it back by hand on " + h + "."
	case !remediate.ValidDest(p.Dest):
		return "It was made on " + h + ", over your SSH access from here, and your charter no longer says how to reach it. Change it back by hand on " + h + "."
	}
	return ""
}

// madeOn is the host as the log names it for the fixes this plan takes back.
func (p *Plan) madeOn() string {
	if p.made != nil {
		return p.made.Host
	}
	return p.Host.Name
}

// here reports whether whitehat makes the plan's fixes on this computer with
// administrator rights: what was taken back is then read from the log only
// such a run writes.
func (p *Plan) here() bool { return p.Local && !p.AsYou }

// TakenBack says when the owner took back the fixes of the plan that were
// taken back, and whether that is every one of them. The zero time: none was.
func (p *Plan) TakenBack(u remediate.Undone) (last time.Time, all bool) {
	n := 0
	for _, s := range p.Steps {
		if at, ok := u.Leaves(p.here(), p.Host.Name, s.Kind, s.Target); ok {
			n++
			if at.After(last) {
				last = at
			}
		}
	}
	return last, n > 0 && n == len(p.Steps)
}

// allTakenBack reports whether the owner took back every fix of the plan.
func (p *Plan) allTakenBack(u remediate.Undone) bool {
	_, all := p.TakenBack(u)
	return all
}

// withoutTakenBack takes the steps the owner took back out of the plan.
func (p *Plan) withoutTakenBack(u remediate.Undone) {
	var keep []Step
	for _, s := range p.Steps {
		if _, ok := u.Leaves(p.here(), p.Host.Name, s.Kind, s.Target); !ok {
			keep = append(keep, s)
		}
	}
	p.Steps = keep
}

// tookBack says that a fix was taken back, for the lists of what whitehat
// leaves alone.
func tookBack(at time.Time) string {
	return "you took whitehat's fix of it back on " + at.Local().Format("2006-01-02")
}

// UndoLines counts what an undo said (Plan.Undo): the steps that are back as
// they were, and why the others are not.
func UndoLines(lines []string) (done int, why []string) {
	for _, l := range lines {
		if strings.HasPrefix(l, "[undone]") {
			done++
		} else if w, ok := strings.CutPrefix(l, "[not undone] "); ok {
			why = append(why, w)
		}
	}
	return done, why
}
