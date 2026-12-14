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
	var ids []string
	for _, fx := range f.Fixes {
		if fx.Kind != "control" {
			return ""
		}
		ids = append(ids, fx.Target)
	}
	at, ok := remediate.NothingNewer(env, f.Host, ids, now.Add(-waitFor))
	if !ok {
		return ""
	}
	return "whitehat looked for updates on " + hostLabel(f.Host) + " at " + at.UTC().Format("2006-01-02 15:04 UTC") +
		" and found nothing newer to install. What is still listed here waits on the programs' makers to publish fixed versions; there is nothing for you to do now. Fix this is offered again a day after that look."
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
