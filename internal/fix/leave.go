package fix

import (
	"whitehat/internal/decide"
	"whitehat/internal/remediate"
)

// Leave says which protections of a computer whitehat must not switch back on
// alone, because the owner recorded that they expect them as they are:
// control ID -> why, in words. host is the charter's name of that computer.
// What the owner took back is not among them: that is looked up right before
// each change (remediate.Apply).
//
// It goes by the newest assessment: a finding about that host that
// offers a control as its fix, and whose newest decision is "expected" on the
// evidence the finding still rests on. A decision on other evidence, or an
// "unexpected" one, leaves nothing alone. Only the owner writes decisions,
// and only one given on this computer counts here: a yes on the phone page
// (decide.Decision.Via) informs, and holds back no fix.
//
// An update fix offered for only part of a finding (remediate.Ongoing:
// winget for the programs named) is not held back either: "expected" there
// accepts what updates cannot change yet, such as a library still inside a
// maker's newest build, and stopping winget for it would stop the updates of
// every other program as well.
func Leave(env, host string) map[string]string {
	if host == "" {
		return nil
	}
	out := map[string]string{}
	findings, err := Latest(env)
	if err != nil {
		return out
	}
	ds, _ := decide.Load(env)
	for _, f := range findings {
		if f.Host != host {
			continue
		}
		d := decide.Latest(ds, f.Key)
		if d == nil || d.Via != "" || d.Pending || d.Verdict != "expected" || !decide.SameEvidence(d.Evidence, f.Evidence) {
			continue
		}
		for _, fx := range f.Fixes {
			if fx.Kind == "control" && out[fx.Target] == "" && !remediate.Ongoing(fx.Kind, fx.Target, f.FixesPartial) {
				out[fx.Target] = "you recorded on " + d.At.UTC().Format("2006-01-02") + " that you expect this (finding " + f.Key + ")"
			}
		}
	}
	return out
}
