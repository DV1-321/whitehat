package assess

import (
	"fmt"
	"sort"
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// autostartTables are the tables of programs that start by themselves, with
// the column that names the entry and the one that holds the program.
var autostartTables = []struct{ table, name, program, label string }{
	{"startup_items", "name", "path", "startup item"},
	{"scheduled_tasks", "path", "action", "scheduled task"},
	{"crontab", "path", "command", "cron job"},
}

// autostart looks at the programs set to start by themselves and raises a
// finding for any that sits in a temporary or shared folder. Software is
// installed under Program Files or /usr; a program that starts by itself from
// a temporary folder is how malware survives a restart. New entries in normal
// folders are left to the look-back (internal/hunt), where they count as one
// small sign.
func (r *run) autostart(h charter.Host, s *snapshot.Snapshot) {
	var odd, ev, seen []string
	var fixes []Fix
	partial := false // an entry here that no built-in fix speaks for
	total := 0
	for _, t := range autostartTables {
		if !s.Has(t.table) {
			continue
		}
		seen = append(seen, t.table)
		rows := s.Rows(t.table)
		total += len(rows)
		hit := false
		for _, row := range rows {
			if row["enabled"] == "0" || strings.EqualFold(row["status"], "disabled") {
				continue
			}
			if runsFromTemp(row[t.program]) {
				odd = append(odd, fmt.Sprintf("%s %s runs %s", t.label, row[t.name], row[t.program]))
				hit = true
				switch {
				case s.Platform != "windows":
					partial = true
				case t.table == "scheduled_tasks":
					fixes = append(fixes, Fix{"task-disable", row["path"]})
				case t.table == "startup_items" && strings.HasSuffix(strings.ToLower(row["source"]), `\currentversion\run`):
					fixes = append(fixes, Fix{"startup-disable", row["source"] + "|" + row["name"]})
				default:
					partial = true
				}
			}
		}
		if hit {
			ev = append(ev, r.snapEv(s, t.table))
		}
	}
	if len(seen) == 0 {
		r.check(h.Name, "autostart", "skip", "this snapshot has no list of startup items or scheduled tasks; collect again with this version")
		return
	}
	if odd = uniq(odd); len(odd) == 0 {
		r.check(h.Name, "autostart", "pass", fmt.Sprintf("%d entries in %s; none runs from a temporary or shared folder", total, strings.Join(seen, ", ")))
		return
	}
	sort.Strings(odd)
	r.check(h.Name, "autostart", "fail", plural(len(odd), "entry runs", "entries run")+" from a temporary or shared folder")
	r.add(Finding{
		Key: "autostart/" + h.Name + "/temp", Host: h.Name, Category: "persistence", Skill: "incident-response",
		Severity: bump("medium", h.Criticality, "high"),
		Title:    fmt.Sprintf("%s starts %s from a temporary or shared folder by itself", h.Name, plural(len(odd), "program", "programs")),
		Detail: "Installed software lives where only administrators can write. A program that is set to start by itself from a temporary or shared folder can be replaced by anyone who can write there, and is a common way for malware to survive a restart. Some installers and updaters do this for a short time:\n- " +
			strings.Join(odd, "\n- "),
		Recommendation: "Check that you recognise each program. If you do not, disable the entry (Task Manager, Startup apps; Task Scheduler; or crontab), run a full antivirus scan, and collect again.",
		Evidence:       ev,
		Fixes:          fixes,
		FixesPartial:   partial && len(fixes) > 0,
		Substance:      odd,
	})
}

// sortedUniq returns the different lines of list, sorted.
func sortedUniq(list []string) []string {
	out := uniq(append([]string(nil), list...))
	sort.Strings(out)
	return out
}

// decoys reports decoy files (whitehat decoy plant) that are no longer as
// they were planted, and a decoy list that has gone.
func (r *run) decoys(h charter.Host, s *snapshot.Snapshot) {
	t, ok := s.Tables["decoys"]
	if !ok {
		if p := r.in.Previous[h.Name]; p != nil && len(p.Rows("decoys")) > 0 {
			r.check(h.Name, "decoys", "fail", "the previous snapshot listed decoy files and this one lists none")
			r.add(Finding{
				Key: "decoy/" + h.Name + "/list", Host: h.Name, Category: "decoy", Skill: "incident-response", Severity: "medium",
				Title:          "The list of decoy files on " + h.Name + " is gone",
				Detail:         fmt.Sprintf("The snapshot of %s listed %s. This snapshot lists none, so the list file on %s was removed or the snapshot was taken elsewhere.", p.CollectedAt.Format("2006-01-02 15:04 UTC"), plural(len(p.Rows("decoys")), "decoy file", "decoy files"), h.Name),
				Recommendation: "If you ran `whitehat decoy remove`, there is nothing to do. Otherwise find out what removed it, then plant the decoys again.",
				Evidence:       []string{r.prevEv(p, "decoys")},
			})
			return
		}
		r.check(h.Name, "decoys", "skip", "no decoy files planted on this host (whitehat decoy plant)")
		return
	}
	if t.Error != "" {
		r.check(h.Name, "decoys", "fail", "the decoy list could not be read: "+t.Error)
		return
	}
	// Rows of another kind (the decoy account, the note about the audit
	// setting) are not files; decoyEvents reports on them.
	var bad []string
	files := 0
	for _, row := range t.Rows {
		if row["kind"] != "" && row["kind"] != "file" {
			continue
		}
		files++
		if row["status"] != "intact" {
			bad = append(bad, row["path"]+" ("+row["status"]+")")
		}
	}
	if len(bad) == 0 {
		r.check(h.Name, "decoys", "pass", plural(files, "decoy file is", "decoy files are")+" as planted")
		return
	}
	r.check(h.Name, "decoys", "fail", plural(len(bad), "decoy file is", "decoy files are")+" not as planted")
	r.add(Finding{
		Key: "decoy/" + h.Name + "/touched", Host: h.Name, Category: "decoy", Skill: "incident-response", Severity: "high",
		Title: fmt.Sprintf("%s on %s changed or disappeared", plural(len(bad), "decoy file", "decoy files"), h.Name),
		Detail: "Decoy files have tempting names and no purpose, so nothing legitimate changes them. Software that rewrites or deletes every file it finds (ransomware, a wiper) does, and so does a person covering their tracks:\n- " +
			strings.Join(bad, "\n- "),
		Recommendation: "If you edited, moved or deleted the file yourself, run `whitehat decoy remove` and `whitehat decoy plant` on " + h.Name + " to start again. If you did not, treat " + h.Name +
			" as compromised: check whether other files in that folder changed at the same time, and consider the emergency stop while you look.",
		Evidence: []string{r.snapEv(s, "decoys")},
	})
}
