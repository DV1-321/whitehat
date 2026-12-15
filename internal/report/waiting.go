package report

import (
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/remediate"
)

// waitFor is how long whitehat's updaters finding nothing newer is taken as
// the answer about a finding. After that the makers may have published, and
// Fix this is offered again, to look again.
const waitFor = 24 * time.Hour

// Waiting says, of a finding that whitehat's updaters can fix only in part
// (programs with published weaknesses), that they looked and found nothing
// newer to install: every fix it names is an updater whose last word on that
// host, in the last day, was that everything was up to date. What is still
// there then waits on the programs' makers, and a Fix this would only do the
// same again. A finding of programs that all wait on their makers carries no
// fix at all, and says the same without looking. "" when neither is so.
func Waiting(env string, f assess.Finding, now time.Time) string {
	if len(f.Fixes) == 0 && assess.OnlyWaiting(f) {
		return "No release with the fix is out yet for what is listed here. It waits on the programs' makers to publish one; there is nothing for you to do now. whitehat compares again at each assessment."
	}
	if !f.FixesPartial || len(f.Fixes) == 0 {
		return ""
	}
	// A fix that asks a maker itself (node-line) counts as an updater does:
	// its last word must be that the maker has nothing newer.
	var ids []string
	var at time.Time
	for _, fx := range f.Fixes {
		if fx.Kind == "control" {
			ids = append(ids, fx.Target)
			continue
		}
		if !remediate.Updates(fx.Kind) {
			return ""
		}
		t, ok := remediate.Looked(env, f.Host, fx.Kind, fx.Target, now.Add(-waitFor))
		if !ok {
			return ""
		}
		if t.After(at) {
			at = t
		}
	}
	if len(ids) > 0 {
		t, ok := remediate.NothingNewer(env, f.Host, ids, now.Add(-waitFor))
		if !ok {
			return ""
		}
		if t.After(at) {
			at = t
		}
	}
	return "whitehat looked for updates on " + hostLabel(f.Host) + " at " + at.UTC().Format("2006-01-02 15:04 UTC") +
		" and found nothing newer to install. What is still listed here waits on the programs' makers to publish fixed versions; there is nothing for you to do now. Fix this is offered again a day after that look."
}

// await marks the findings of a run that wait on a maker: Waiting has words
// for them, so there is nothing to install and nothing for the owner to do.
// They are left out of the open findings, the score and the questions, and
// shown in a list of their own until that changes. Two kinds never are: a
// weakness CISA lists as used in attacks, which the owner should know is
// open even when no update is out, and a sign of compromise. It reads the
// log of fixes; it writes nothing.
func await(env string, run *pastRun, now time.Time) {
	run.waiting = nil
	for _, f := range run.Findings {
		if _, done := run.settled[f.Key]; done {
			continue
		}
		if _, exp := run.expected[f.Key]; exp {
			continue
		}
		if len(f.KEV) > 0 || signOf(f) != "" {
			continue
		}
		if w := Waiting(env, f, now); w != "" {
			if run.waiting == nil {
				run.waiting = map[string]string{}
			}
			run.waiting[f.Key] = w
		}
	}
}

// Stays says in a few words why a finding is still there after whitehat read
// its host again: its updaters found nothing newer, or whitehat has no fix
// for it and it needs the owner. "" when neither says it.
func Stays(env string, f assess.Finding, now time.Time) string {
	if Waiting(env, f, now) != "" {
		return "nothing newer to install yet; it waits on the makers"
	}
	if len(f.Fixes) == 0 && !assess.IsDecoyReview(f.Key) {
		return "whitehat has no fix for this; it needs you (open it under Findings)"
	}
	return ""
}
