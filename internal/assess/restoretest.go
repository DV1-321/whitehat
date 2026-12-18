package assess

import (
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/restoretest"
	"whitehat/internal/snapshot"
)

// restoreStale is how old the last restore test may be before what it found
// is no longer read as how things are now. It runs weekly.
const restoreStale = 15 * 24 * time.Hour

// restoreTest reads the weekly sample restore a host ran on itself
// (internal/restoretest): a small file left a week before, looked for in the
// backup and read back. A backup that ran after the file was left and gives
// nothing back that reads the same is a finding: it may not give back the
// files that matter either. That a backup runs at all is the backups check's
// part (backups.go); a test that could not be tried, or a backup that has not
// run since, is said in the check and is no finding.
func (r *run) restoreTest(h charter.Host, s *snapshot.Snapshot) {
	const name = "restore test"
	rec, ok := restoretest.FromRows(s.Rows(restoretest.Table))
	weekly := r.in.Charter.Rules.LiveDrill == "weekly"
	switch {
	case !ok && !s.Has(restoretest.Table):
		return // collected by a version that does not send it, or no test ran
	case !ok:
		r.check(h.Name, name, "skip", "the restore test's record could not be read")
		return
	}
	when := rec.At.UTC().Format("2006-01-02")
	if s.CollectedAt.Sub(rec.At) > restoreStale {
		why := "the last restore test was on " + when + ", too long ago to say how things are now"
		if weekly {
			why += "; whitehat's hourly task runs it each week, so that task may not be running"
		}
		r.check(h.Name, name, "skip", why)
		return
	}
	var found, missing, other []string
	for _, p := range rec.Last {
		line := restoreWhere(p) + ": " + p.Detail
		switch p.Result {
		case restoretest.Found:
			found = append(found, line)
		case restoretest.Missing:
			missing = append(missing, line)
		default:
			other = append(other, line)
		}
	}
	var left []string
	for _, p := range rec.Places {
		if p.Result == restoretest.Skip {
			other = append(other, restoreWhere(p)+": no test file left: "+p.Detail)
		} else {
			left = append(left, restoreWhere(p))
		}
	}
	other = append(other, rec.Problems...)
	if len(missing) > 0 {
		r.add(Finding{
			Key: "backup/" + h.Name + "/restore-failed", Host: h.Name, Category: "backup", Severity: bump("medium", h.Criticality, "high"),
			Title: "The backup of " + h.Name + " did not give back whitehat's test file",
			Detail: "Each week whitehat leaves a small test file where " + h.Name + "'s backup copies from, and a week later reads it back from the backup. " +
				"The backup ran after the file was left, but holds no copy of it that reads the same:\n- " + strings.Join(missing, "\n- ") +
				"\nA backup that does not give back this file may not give back the files that matter either. whitehat tries again next week.",
			Recommendation: restoreHowTo(s.Platform) + " If the test file's folder is left out of the backup on purpose, answer \"I expect this\".",
			Evidence:       []string{r.snapEv(s, restoretest.Table)},
			Substance:      []string{"the backup of " + h.Name + " did not give back the test file"},
			Fixes:          backupFixes(s.Platform),
			FixesPartial:   backupFixes(s.Platform) != nil,
		})
	}
	var note []string
	if len(found) > 0 {
		note = append(note, strings.Join(found, "; "))
	}
	if len(missing) > 0 {
		note = append(note, "not given back: "+strings.Join(missing, "; "))
	}
	if len(other) > 0 {
		note = append(note, strings.Join(other, "; "))
	}
	if len(left) > 0 {
		note = append(note, "test file left on "+when+" for "+strings.Join(left, ", "))
	}
	status := "skip"
	switch {
	case len(missing) > 0:
		status = "fail"
	case len(found) > 0:
		status = "pass"
	}
	if len(note) == 0 {
		note = append(note, "no backup on "+h.Name+" that whitehat can read back (File History on Windows, Time Machine on a Mac)")
	}
	r.check(h.Name, name, status, strings.Join(note, "; "))
}

// restoreWhere names one test file's backup in a few words.
func restoreWhere(p restoretest.Place) string {
	w := "File History"
	if p.Kind == restoretest.TimeMachine {
		w = "Time Machine"
	}
	if p.Account != "" {
		w += " of " + p.Account
	}
	return w
}

// restoreHowTo says what to look at when the backup did not give the file
// back.
func restoreHowTo(platform string) string {
	switch platform {
	case "windows":
		return "Press Fix this to open the backup settings and check that File History is on, copies to the disk you expect, and does not leave out the Contacts folder, where the test file is. To try a restore yourself: Control Panel, File History, \"Restore personal files\"."
	case "darwin":
		return "Press Fix this to open Time Machine's settings and check that it backs up to the disk you expect and does not leave out /Users/Shared, where the test file is. To try a restore yourself: open that folder in Finder and choose Browse Time Machine Backups."
	}
	return "Check that the backup copies the folder of the test file, and try to restore one file from it by hand."
}
