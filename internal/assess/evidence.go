package assess

import (
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/locker"
	"whitehat/internal/snapshot"
)

// evidenceRecord reports what the witness copy kept here says about a host's
// evidence record (internal/locker): that it was cut, rewritten, replaced or
// removed since the last inventory. The comparing is done by the caller, which
// keeps the copy; here it becomes a finding. The words are locker's own fixed
// sentences: nothing the host sent is in them.
func (r *run) evidenceRecord(h charter.Host, s *snapshot.Snapshot) {
	const name = "evidence record"
	problems, compared := r.in.Evidence[h.Name]
	switch {
	case !s.Has(locker.Table) && !compared:
		return // this host keeps no record, or was collected by a version that does not send it
	case !compared:
		r.check(h.Name, name, "skip", "the inventory carries the end of the record, and it was not compared with what the host said before")
		return
	case len(problems) == 0:
		r.check(h.Name, name, "pass", "the end of this host's evidence record follows on from what it said before")
		return
	}
	r.check(h.Name, name, "fail", strings.Join(problems, "; "))
	r.add(Finding{
		Key: "collector/" + h.Name + "/evidence-record", Host: h.Name, Category: "evidence-record", Skill: "incident-response", Severity: "high",
		Title: "The record of what the tripwires saw on " + h.Name + " is not the one it was",
		Detail: "whitehat on " + h.Name + " keeps a record of what its tripwires saw, each entry naming the one before. This computer keeps a copy of where that record ended. Compared with the copy: " +
			strings.Join(problems, "; ") + ". Somebody who wanted an entry gone would have to do exactly this. It also happens when the environment folder was restored from a backup or made anew.",
		Recommendation: "On " + h.Name + ", run `whitehat evidence -env <folder>` and compare with the anchors in the messages whitehat sent to your phone (`-anchor`). " +
			"If you did not restore or remake that folder yourself, treat the entries that are missing as removed on purpose and look at that computer before trusting it.",
		Evidence:  []string{r.snapEv(s, locker.Table)},
		Substance: problems,
	})
}
