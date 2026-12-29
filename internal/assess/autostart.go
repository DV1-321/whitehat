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
	{"launch_items", "label", "program", "launch item"},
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
	unread := startupUnread(s)
	for _, t := range autostartTables {
		if !s.Has(t.table) || t.table == "startup_items" && unread != "" {
			continue
		}
		seen = append(seen, t.table)
		rows := s.Rows(t.table)
		total += len(rows)
		hit := false
		for _, row := range rows {
			if row["enabled"] == "0" || strings.EqualFold(row["status"], "disabled") || launchOff(row) {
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
	if odd = uniq(odd); len(odd) == 0 && unread != "" {
		so, rest := ", so nothing can be said about what starts by itself on this Mac.", ""
		if len(seen) > 0 {
			so = ", so the items that open at sign-in were not checked."
			rest = fmt.Sprintf(" The %d entries in %s are fine.", total, strings.Join(seen, ", "))
		}
		r.check(h.Name, "autostart", "skip", "the list of startup items "+unread+so+rest+
			" macOS most likely keeps the list from the program whitehat was started from: give that program Full Disk Access (System Settings, Privacy & Security), then collect again")
		return
	}
	if len(seen) == 0 {
		r.check(h.Name, "autostart", "skip", "this snapshot has no list of startup items or scheduled tasks; collect again with this version")
		return
	}
	if len(odd) == 0 {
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

// startupUnread says in what way a Mac's list of startup items was not read,
// or "". macOS keeps its list of background items from a program without
// Full Disk Access; osquery then gives no rows and no error, only a line in
// its log, which the collector keeps as the table's error. A Mac's list is
// never empty (Apple's own items are in it), so an empty one from an earlier
// collector was not read either. "0 entries, none from a temporary folder"
// would be an all-clear about a list nobody saw.
func startupUnread(s *snapshot.Snapshot) string {
	t, ok := s.Tables["startup_items"]
	switch {
	case !ok || s.Platform != "darwin":
		return ""
	case t.Error != "":
		why, _, _ := strings.Cut(t.Error, "\n")
		return "could not be read (" + why + ")"
	case len(t.Rows) == 0:
		return "came back empty, which a Mac's never is"
	}
	return ""
}

// launchOff reports whether a Mac's launch item is switched off in its own
// file (osquery gives the Disabled key as 1 or true).
func launchOff(row map[string]string) bool {
	return row["disabled"] == "1" || strings.EqualFold(row["disabled"], "true")
}

// LaunchOff is launchOff, for the look-back and the live watch.
func LaunchOff(row map[string]string) bool { return launchOff(row) }

// sortedUniq returns the different lines of list, sorted.
func sortedUniq(list []string) []string {
	out := uniq(append([]string(nil), list...))
	sort.Strings(out)
	return out
}

// IsDecoyReview reports whether key is the finding that asks the person to
// look the decoy list over (decoyListTrust). Its fix is no command: on the
// computer itself, the person is shown the list and keeps it if they set
// those decoys up (whitehat fix with the list's SHA-256).
func IsDecoyReview(key string) bool {
	return strings.HasPrefix(key, "decoy/") && strings.HasSuffix(key, "/list-review")
}

// decoyListTrust reports a decoy list the collector could not take for
// whitehat's own (decoy.Untrusted): one a program running as the person
// could have changed, to hide a touched decoy or to have "decoy remove"
// delete a file of its choosing.
func (r *run) decoyListTrust(h charter.Host, s *snapshot.Snapshot) {
	for _, w := range s.Warnings {
		why, ok := strings.CutPrefix(w, "decoy-list-untrusted: ")
		if !ok {
			continue
		}
		ev := "osquery_info"
		if s.Has("decoys") {
			ev = "decoys"
		}
		r.add(Finding{
			Key: "decoy/" + h.Name + "/list-review", Host: h.Name, Category: "decoy", Skill: "incident-response", Severity: "medium",
			Title: "The decoy list on " + h.Name + " waits for you to look it over",
			Detail: "whitehat could not take the list of decoys on " + h.Name + " for its own: " + why + ". A program running as you could have changed it, to hide a decoy it touched or to have `whitehat decoy remove` delete a file of its choosing. " +
				"Until you look it over, the decoy checks of " + h.Name + " rest on it. Lists written by whitehat before 0.3.52 are all asked about once.",
			Recommendation: "On " + h.Name + "'s own whitehat page, press Fix this. It shows the decoys the list records. If you set those up, press Yes and approve the Windows prompt. If you did not, press nothing and leave the list as it is: something changed it, and it is evidence.",
			Evidence:       []string{r.snapEv(s, ev)},
		})
		return
	}
}

// decoys reports decoy files (whitehat decoy plant) that are no longer as
// they were planted, and a decoy list that has gone.
func (r *run) decoys(h charter.Host, s *snapshot.Snapshot) {
	r.decoyListTrust(h, s)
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
