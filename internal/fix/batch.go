package fix

import (
	"path/filepath"
	"sort"
	"strings"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/remediate"
)

// AllKey is the key the progress note of "fix everything" carries, in place
// of one finding's.
const AllKey = "all"

// Batch is everything whitehat can fix at one press: the plans of the open
// findings whose built-in fixes may start without a further question, in the
// order they run, and the open findings it leaves, each with why.
//
// A batch adds nothing a person could not start one finding at a time with
// "Fix this": the same plans, the same charter rules, the same commands.
type Batch struct {
	Do   []*Plan
	Left []Left
}

// Left is an open finding a batch does not touch.
type Left struct {
	Finding assess.Finding
	Why     string
}

// All plans the batch for the newest assessment. local is the charter host
// this computer is. notOpen gives a reason for a finding that is not open
// (fixed already, expected by the owner, waiting on its maker); such a finding
// is in neither list.
func All(env, local string, notOpen func(assess.Finding) string) (*Batch, error) {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return nil, err
	}
	findings, err := Latest(env)
	if err != nil {
		return nil, err
	}
	b := &Batch{}
	undone := remediate.LoadUndone(env)
	for _, f := range findings {
		if !ValidKey(f.Key) || (notOpen != nil && notOpen(f) != "") {
			continue
		}
		p, err := planFor(env, c, f, local)
		if err != nil {
			continue
		}
		switch {
		case p.DecoyList:
			b.Left = append(b.Left, Left{f, "whitehat shows you the decoy list first: press Fix this on the finding"})
		case p.NoFix:
			b.Left = append(b.Left, Left{f, "whitehat has no fix for it: it is a question for you"})
		case p.Blocked != "":
			b.Left = append(b.Left, Left{f, strings.SplitN(p.Blocked, "\n", 2)[0]})
		case p.allTakenBack(undone):
			at, _ := p.TakenBack(undone)
			b.Left = append(b.Left, Left{f, remediate.TookBack(at) + ": press Fix this on the finding to have it made again"})
		case p.hasNative():
			b.Left = append(b.Left, Left{f, p.nativeFirst()})
		case p.AsksFirst():
			b.Left = append(b.Left, Left{f, "its fix removes something whitehat cannot put back, so it asks first: press Fix this on the finding"})
		case p.hasControl(func(c remediate.Control) bool { return c.Manual }):
			b.Left = append(b.Left, Left{f, "its fix can stop a program you use, so read the finding first and then press Fix this on it"})
		default:
			// A finding with several fixes keeps those nobody took back.
			p.withoutTakenBack(undone)
			b.Do = append(b.Do, p)
		}
	}
	// This computer first, then the others by name; on each, the quick fixes
	// before the ones that install updates.
	sort.SliceStable(b.Do, func(i, j int) bool {
		x, y := b.Do[i], b.Do[j]
		if x.Local != y.Local {
			return x.Local
		}
		if x.Host.Name != y.Host.Name {
			return x.Host.Name < y.Host.Name
		}
		return x.Minutes() < y.Minutes()
	})
	return b, nil
}

// Admin are the plans that change this computer with administrator rights.
func (b *Batch) Admin() []*Plan {
	var out []*Plan
	for _, p := range b.Do {
		if p.Local && !p.AsYou {
			out = append(out, p)
		}
	}
	return out
}

// Here are the plans that run without those rights: as the person on this
// computer, or on another host over the person's SSH access.
func (b *Batch) Here() []*Plan {
	var out []*Plan
	for _, p := range b.Do {
		if !p.Local || p.AsYou {
			out = append(out, p)
		}
	}
	return out
}

// AloneRank orders the severities whose findings whitehat fixes by itself
// (charter: finding_fixes: alone), the most severe first. A finding of any
// other severity waits for the owner.
var AloneRank = map[string]int{"critical": 0, "high": 1, "medium": 2}

// hasControl reports whether a step of the plan is a protection for which is says
// yes.
func (p *Plan) hasControl(is func(remediate.Control) bool) bool {
	for _, s := range p.Steps {
		for _, c := range remediate.Controls {
			if s.Kind == "control" && c.ID == s.Target && is(c) {
				return true
			}
		}
	}
	return false
}

// KeptAlone reports whether every step of the plan is a protection that the
// run alone (auto_actions; also is the charter's auto_actions_also) already
// keeps right. That run has its own record and its own list of what to leave,
// so fixing findings alone leaves such a plan to it.
func (p *Plan) KeptAlone(also []string) bool {
	for _, s := range p.Steps {
		if s.Kind != "control" {
			return false
		}
		may := false
		for _, c := range remediate.Controls {
			if c.ID == s.Target {
				may = c.MayAlone(also)
			}
		}
		if !may {
			return false
		}
	}
	return len(p.Steps) > 0
}

// Alone are the plans whitehat applies by itself under charter c when it says
// finding_fixes: alone, the most severe first: findings of medium severity or
// worse, not kept right by the run alone, not a protection that only a press
// sets (remediate.Control.Press), and on another host only when the charter
// also says remote_fixes: alone. Which task runs each, and whether a
// try is due, is for the caller.
func (b *Batch) Alone(c *charter.Charter) []*Plan {
	var out []*Plan
	for _, p := range b.Do {
		if _, ok := AloneRank[p.Finding.Severity]; !ok || p.KeptAlone(c.Rules.AutoAlso) ||
			p.hasControl(func(c remediate.Control) bool { return c.Press }) || (!p.Local && !c.Rules.RemoteAlone()) {
			continue
		}
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool { return AloneRank[out[i].Finding.Severity] < AloneRank[out[j].Finding.Severity] })
	return out
}

// Hosts names the hosts of plans, each once, in their order.
func Hosts(plans []*Plan) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range plans {
		if !seen[p.Host.Name] {
			seen[p.Host.Name] = true
			out = append(out, p.Host.Name)
		}
	}
	return out
}

// Minutes is how long plans may take together.
func Minutes(plans []*Plan) int {
	n := 0
	for _, p := range plans {
		n += p.Minutes()
	}
	return n
}

// Fresh returns p with only the steps that ran has not seen on p's host, and
// notes them in ran: two findings that name the same fix (one updater, say)
// have it run once in a batch. The plan returned has no steps when every one
// of them ran already.
func (p *Plan) Fresh(ran map[string]bool) *Plan {
	q := *p
	q.Steps = nil
	for _, s := range p.Steps {
		id := p.Host.Name + "\x00" + s.Kind + "\x00" + s.Target
		if !ran[id] {
			ran[id] = true
			q.Steps = append(q.Steps, s)
		}
	}
	return &q
}
