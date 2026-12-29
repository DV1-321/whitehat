package hunt

import (
	"regexp"
	"strings"
	"time"

	"whitehat/internal/collect"
	"whitehat/internal/drift"
	"whitehat/internal/snapshot"
	"whitehat/internal/startup"
)

// Windows and the programs on it open and close ports, re-create rules and
// tasks, and update themselves all the time. The rules in this file keep that
// from adding up to a pattern, while what an intruder does still counts:
//   - a listener, a firewall rule or a program set to start by itself that
//     was established before and comes back is not new (Sightings). What it
//     runs is part of what it is, so another program in its place is new;
//   - Microsoft Defender switching off counts less when the same comparison
//     shows another antivirus being installed and taking over (handover);
//   - a Store app's firewall rule that came with an update of the app, and a
//     built-in Windows task that Windows switched on or off, are not new;
//   - what launches nothing (Windows' note that it told the user about a new
//     startup program, an entry switched off) is not a program set to start;
//   - whitehat's own scheduled tasks, each exactly as its scripts register it
//     for the installed whitehat (ownTask), and its jobs on Linux and macOS
//     (ownJob), are not programs set to start.
//     Registering them again, as every install does, changes them.
// Signs that mean a way to keep access, weaker protection that is not a
// handover, accounts, keys and decoys are not touched here.

// SeenSnapshots is how many earlier snapshots must hold a thing before it
// counts as established.
const SeenSnapshots = 2

// seenTables are the tables whose things are remembered.
var seenTables = []string{"listening_ports", "firewall_rules", "scheduled_tasks", "startup_items", "launch_items"}

// Sightings remembers in which snapshots of one computer, all taken with the
// same rights, each thing (by its drift.Change ID) was present. Snapshots are
// added oldest first. The caller keeps one record per computer (hardware
// UUID) and kind of rights.
type Sightings struct {
	ids map[string]*sighting
	// first holds, per table, what the oldest snapshot that had the table
	// held.
	first map[string]map[string]bool
}

type sighting struct {
	n     int
	first time.Time
	days  map[string]bool
}

// NewSightings returns an empty record.
func NewSightings() *Sightings {
	return &Sightings{ids: map[string]*sighting{}, first: map[string]map[string]bool{}}
}

// Add records what one snapshot holds.
func (s *Sightings) Add(snap *snapshot.Snapshot) {
	day := snap.CollectedAt.UTC().Format("2006-01-02")
	for _, t := range seenTables {
		if !snap.Has(t) {
			continue
		}
		base := s.first[t]
		if base == nil {
			base = map[string]bool{}
			s.first[t] = base
		} else {
			base = nil // not the first snapshot with the table
		}
		once := map[string]bool{}
		for _, id := range drift.IDs(snap, t) {
			if once[id] {
				continue
			}
			once[id] = true
			if base != nil {
				base[id] = true
			}
			g := s.ids[id]
			if g == nil {
				g = &sighting{first: snap.CollectedAt, days: map[string]bool{}}
				s.ids[id] = g
			}
			g.n++
			g.days[day] = true
		}
	}
}

// Before reports whether a thing was established before at: present in at
// least SeenSnapshots of the snapshots added, on at least two days, the first
// of them at least a Window before at. Something shown once, or only in the
// last week, is not established: an intruder who opens a port for one
// snapshot must not make it known, and in the first week of a history
// nothing is.
func (s *Sightings) Before(id string, at time.Time) bool {
	if s == nil || id == "" {
		return false
	}
	g := s.ids[id]
	return g != nil && g.n >= SeenSnapshots && len(g.days) >= 2 && !g.first.After(at.Add(-Window))
}

// FromStart reports whether a thing was in the oldest snapshot added that
// had its table.
func (s *Sightings) FromStart(table, id string) bool {
	return s != nil && s.first[table][id]
}

// pass is the comparison of one snapshot with the one before it.
type pass struct {
	prev, cur *snapshot.Snapshot
	opt       Options
	seen      *Sightings
	by        map[string][]string
	handover  string // the antivirus that took over from Defender, if any
}

func (p *pass) put(kind, detail string) { p.by[kind] = append(p.by[kind], detail) }

func (p *pass) temp(path string) bool { return p.opt.Temp != nil && path != "" && p.opt.Temp(path) }

// known reports whether the thing a change is about was established before
// this snapshot.
func (p *pass) known(c drift.Change) bool { return p.seen.Before(c.ID, p.cur.CollectedAt) }

// paths lists the values of one column over rows, without repeats.
func paths(rows []map[string]string, col string) []string {
	var out []string
	for _, r := range rows {
		if v := r[col]; v != "" && !contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// userWritable are folders inside System32 that every signed-in user can
// write to.
var userWritable = map[string]bool{"tasks": true, "tasks_migrated": true, "spool": true, "com": true, "fxstmp": true, "logfiles": true, "microsoft": true}

// SystemPath reports whether a program path is in a folder only an
// administrator can write: Program Files, or Windows' own System32 itself
// or one folder below it (System32\OpenSSH), leaving out the folders below
// it that users can write to.
func SystemPath(p string) bool {
	p = strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	if climbs(p) {
		return false
	}
	for _, root := range []string{`c:\program files\`, `c:\program files (x86)\`} {
		if strings.HasPrefix(p, root) {
			return true
		}
	}
	for _, root := range []string{`c:\windows\system32\`, `%systemroot%\system32\`, `%windir%\system32\`} {
		if rest, ok := strings.CutPrefix(p, root); ok {
			parts := strings.Split(rest, `\`)
			return len(parts) == 1 || len(parts) == 2 && !userWritable[parts[0]]
		}
	}
	return false
}

// climbs reports whether a path has a part that leads up out of the folder
// before it: "..", or dots and spaces that Windows reads as "..".
func climbs(p string) bool {
	for _, part := range strings.Split(strings.ReplaceAll(p, "/", `\`), `\`) {
		if strings.Count(part, ".") >= 2 && strings.Trim(part, ". ") == "" {
			return true
		}
	}
	return false
}

// listener counts a port open to other machines that was not before, and a
// known port that a new program now holds. Every row under the listener is
// looked at: several programs of one name can share it.
func (p *pass) listener(c drift.Change) {
	a := c.Row["address"]
	if strings.HasPrefix(a, "127.") || a == "::1" {
		return
	}
	var fresh []string
	if c.Kind == "added" {
		fresh = paths(c.Rows, "process_path")
	} else {
		was := paths(c.WasRows, "process_path")
		for _, v := range paths(c.Rows, "process_path") {
			if !contains(was, v) {
				fresh = append(fresh, v)
			}
		}
		if len(fresh) == 0 {
			return // the program is the same, or its path is no longer read
		}
	}
	for _, v := range fresh {
		if p.temp(v) {
			p.put("temp-listener", v+" on port "+c.Row["port"])
			return
		}
	}
	switch {
	case ownListener(c.Row["process"], fresh):
		return // whitehat's own page for the phone, or its decoy port
	case c.Row["process"] != "" && p.known(c):
		return // established before, and back with the same program
	case c.Kind == "added":
		p.put("new-listener", c.Subject)
	default:
		for _, v := range fresh {
			if !SystemPath(v) {
				// A program moved within Program Files or System32 is an
				// update; anywhere else it is a new program on a known port.
				p.put("new-listener", c.Subject+" now held by "+v)
				return
			}
		}
	}
}

// ownListener says whether a new listener is whitehat's own: the program is
// named whitehat and every path it runs from is where programs are installed
// (a program of that name anywhere else is not taken at its word).
func ownListener(process string, fresh []string) bool {
	if n := strings.ToLower(strings.TrimSpace(process)); n != "whitehat" && n != "whitehat.exe" {
		return false
	}
	for _, v := range fresh {
		if !SystemPath(v) {
			return false
		}
	}
	return len(fresh) > 0
}

func (p *pass) autostart(c drift.Change) {
	prog := c.Row[autostartProgram[c.Table]]
	switch {
	case c.Table == "scheduled_tasks" && c.Row["enabled"] == "0":
		return // switched off
	case c.Table == "startup_items" && strings.EqualFold(c.Row["status"], "disabled"):
		return
	case c.Table == "launch_items" && (c.Row["disabled"] == "1" || strings.EqualFold(c.Row["disabled"], "true")):
		return
	case c.Table == "startup_items" && strings.HasSuffix(strings.ToLower(c.Row["source"]), `\runnotification`):
		return // Windows' note that it told the user; it launches nothing
	}
	for _, v := range paths(c.Rows, autostartProgram[c.Table]) {
		if p.temp(v) {
			p.put("temp-autostart", c.Subject+" runs "+v)
			return
		}
	}
	switch {
	case c.Kind == "added" && p.known(c):
		return // established before, and back with the same program
	case c.Kind == "added" && p.updaterRunOnce(c):
		return
	case c.Table == "scheduled_tasks" && ownTask(p.cur, c.Row):
		return
	case c.Table == "startup_items" && c.Row["source"] == "/Library/LaunchDaemons/"+c.Row["name"] && ownJob(p.cur, c.Row["name"]):
		return
	case c.Table == "launch_items" && ownLaunchItem(p.cur, c.Row):
		return
	case c.Kind == "changed" && windowsTaskFlip(c) && p.seen.FromStart(c.Table, c.ID):
		return
	}
	if prog == "" {
		p.put("new-autostart", c.Subject+" runs a program the inventory does not name (often a COM handler)")
		return
	}
	p.put("new-autostart", c.Subject+" runs "+prog)
}

// SelfTable is the inventory table in which whitehat says how its own
// scheduled tasks stand (health.Table; health imports this package, so the
// name is written here too, and a test keeps the two the same).
const SelfTable = "whitehat_self"

// ownTask reports whether a scheduled task is one of whitehat's own, exactly
// as its scripts register it. All of these must hold, because anyone may name
// a task "whitehat ...":
//   - whitehat's table in the same snapshot marks the task's whole command as
//     one its scripts write for the installed whitehat and this environment
//     folder (health.Own), and says nothing wrong with the task but a failed
//     last run;
//   - the task is in the root folder, and no other task on the computer has
//     its name (whitehat reads its tasks by name, in any folder);
//   - the program the inventory names for it is one such a command starts:
//     PowerShell as the scripts name it, Windows' own console host, or a
//     whitehat program where only an administrator can write.
//
// A snapshot from a whitehat older than this rule has no such mark, so its
// tasks still count.
func ownTask(snap *snapshot.Snapshot, row map[string]string) bool {
	name := row["name"]
	if !strings.HasPrefix(strings.ToLower(name), "whitehat ") || !strings.EqualFold(row["path"], `\`+name) {
		return false
	}
	same := 0
	for _, r := range snap.Rows("scheduled_tasks") {
		if strings.EqualFold(r["name"], name) {
			same++
		}
	}
	if same != 1 || !markedOwn(snap, name) {
		return false
	}
	// The collector keeps only the program of the action; osquery itself
	// gives the working folder, the program and its arguments in one line, as
	// a snapshot from elsewhere may still have it. Both are read the same way.
	action := strings.ToLower(collect.ProgramOnly(row["action"]))
	file := action[strings.LastIndex(action, `\`)+1:]
	return action == "powershell.exe" ||
		SystemPath(action) && (strings.HasSuffix(action, `\system32\conhost.exe`) || strings.Contains(file, "whitehat") && strings.HasSuffix(file, ".exe"))
}

// ownJob reports whether a file that systemd or launchd starts programs by is
// one of whitehat's own jobs on Linux or macOS: whitehat's table in the same
// snapshot says that the file of that job, in the folder only root writes, is
// as whitehat itself makes it (markedOwn).
func ownJob(snap *snapshot.Snapshot, file string) bool {
	name := startup.Named(file)
	return name != "" && markedOwn(snap, name)
}

// ownLaunchItem reports whether a Mac's launch item is whitehat's own: one of
// its jobs, in the folder only root writes and marked as its own (ownJob), or
// its notice at sign-in, which starts the installed whitehat.
func ownLaunchItem(snap *snapshot.Snapshot, row map[string]string) bool {
	if file, ok := strings.CutPrefix(row["path"], "/Library/LaunchDaemons/"); ok && !strings.Contains(file, "/") {
		return ownJob(snap, file)
	}
	return row["path"] == "/Library/LaunchAgents/whitehat.notice.plist" && row["program"] == "/opt/whitehat/whitehat"
}

// markedOwn reports whether whitehat's table in a snapshot marks the task
// name as its own (health.Own), with nothing wrong but a failed last run.
func markedOwn(snap *snapshot.Snapshot, name string) bool {
	own := false
	for _, r := range snap.Rows(SelfTable) {
		if !strings.EqualFold(r["task"], name) {
			continue
		}
		switch {
		case r["kind"] == "task" && r["own"] == "1":
			own = true
		case r["kind"] == "problem" && r["code"] != "failed":
			return false
		}
	}
	return own
}

// jobTrouble is what whitehat's table says is wrong with one of its own jobs
// in a way that somebody's change makes, in words (the codes are
// health.Problem's). A run that ended with an error, and a task that runs
// but should be registered again, are left to "whitehat tasks".
var jobTrouble = map[string]string{
	"other-copy":   "now starts another copy of whitehat than the installed one",
	"missing":      "now starts a program that is not there",
	"unsafe":       "now starts whitehat from a place that is not safe",
	"unreadable":   "now runs with administrator rights and starts something that is not whitehat's",
	"foreign":      "now starts no whitehat program",
	"disabled":     "was switched off",
	"more-actions": "now starts something else after whitehat",
}

// ownJobsChanged lists whitehat's own jobs that this snapshot says are
// changed and the one before did not. Stopping the guard is what an intruder
// does first, and a job that keeps its name and starts something else shows
// in no other table on Linux. A snapshot from a whitehat without the table
// says nothing either way.
func ownJobsChanged(prev, cur *snapshot.Snapshot) []string {
	if !prev.Has(SelfTable) || !cur.Has(SelfTable) {
		return nil
	}
	was := map[string]bool{}
	for _, r := range prev.Rows(SelfTable) {
		if r["kind"] == "problem" {
			was[strings.ToLower(r["task"])+"\x00"+r["code"]] = true
		}
	}
	var out []string
	for _, r := range cur.Rows(SelfTable) {
		words, ok := jobTrouble[r["code"]]
		if r["kind"] != "problem" || !ok || was[strings.ToLower(r["task"])+"\x00"+r["code"]] {
			continue
		}
		line := `"` + r["task"] + `" ` + words
		if d := r["detail"]; d != "" && r["code"] != "disabled" {
			line += " (" + d + ")"
		}
		out = append(out, line)
	}
	return out
}

// windowsTaskFlip reports whether a change is one of Windows' own tasks,
// running a program of Windows, switched on or off with its program
// unchanged: Windows Update does that to its own tasks.
func windowsTaskFlip(c drift.Change) bool {
	if c.Table != "scheduled_tasks" || c.Was == nil || c.Was["action"] != c.Row["action"] {
		return false
	}
	// osquery gives the whole action line, the program with its arguments;
	// the program is what is judged (ownTask).
	action := strings.ToLower(collect.ProgramOnly(c.Row["action"]))
	return strings.HasPrefix(strings.ToLower(c.Row["path"]), `\microsoft\windows\`) && !climbs(action) &&
		(strings.HasPrefix(action, `%systemroot%\system32\`) || strings.HasPrefix(action, `%windir%\system32\`) || strings.HasPrefix(action, `c:\windows\system32\`))
}

// versionFolder is a folder named by a version in a path.
var versionFolder = regexp.MustCompile(`\\(\d+(?:\.\d+){1,3})\\`)

// updaterRunOnce reports whether a startup entry is one an updater leaves to
// finish its work at the next start: a RunOnce entry of the whole computer,
// for a program in a version folder under Program Files, where this same
// comparison shows a program moving to that version.
func (p *pass) updaterRunOnce(c drift.Change) bool {
	path := c.Row["path"]
	if c.Table != "startup_items" || !strings.HasPrefix(strings.ToUpper(c.Row["source"]), `HKEY_LOCAL_MACHINE\`) ||
		!strings.HasSuffix(strings.ToLower(c.Row["source"]), `\runonce`) || !SystemPath(path) {
		return false
	}
	m := versionFolder.FindStringSubmatch(path)
	if m == nil {
		return false
	}
	for _, row := range p.cur.Rows("programs") {
		if row["version"] == m[1] && !versionsOf(p.prev, row["name"])[m[1]] {
			return true
		}
	}
	return false
}

func allows(row map[string]string) bool {
	return row != nil && strings.EqualFold(row["action"], "allow")
}

// firewall counts a rule that lets traffic in and did not before: a new allow
// rule, a rule turned from blocking to allowing, or an allow rule that now
// also applies on public networks.
func (p *pass) firewall(c drift.Change) {
	if !allows(c.Row) {
		return
	}
	var why string
	switch {
	case c.Kind == "added":
	case !allows(c.Was):
		why = " (it blocked before and now lets traffic in)"
	default:
		var more []string
		for _, n := range []string{"domain", "private", "public"} {
			if c.Was["profile_"+n] != "1" && c.Row["profile_"+n] == "1" {
				more = append(more, n)
			}
		}
		if len(more) == 0 {
			return
		}
		why = " (now also on " + strings.Join(more, " and ") + " networks)"
	}
	if p.known(c) || c.Kind == "added" && c.Row["app_name"] == "" && storeUpdate(c.Row["name"], p.prev, p.cur) {
		return
	}
	line := c.Row["name"]
	if c.Row["app_name"] != "" {
		line += " for " + c.Row["app_name"]
	}
	what := c.Row["protocol"]
	if ports := c.Row["local_ports"]; ports != "" && ports != "*" && !strings.EqualFold(ports, "any") {
		what += " port " + ports
	}
	if what != "" {
		line += " (" + what + ")"
	}
	p.put("firewall-allow", line+why)
}

// storeRule is the name Windows gives a Store app's firewall rule:
// @{Name_Version_Architecture_ResourceId_PublisherId?ms-resource://...}.
var storeRule = regexp.MustCompile(`^@\{([A-Za-z0-9][A-Za-z0-9.\-]*)_(\d+\.\d+\.\d+\.\d+)_[A-Za-z0-9]+_[^_?]*_([a-z0-9]{13})\?`)

// microsoftPublishers are the publisher IDs of Microsoft's own Store
// packages.
var microsoftPublishers = map[string]bool{"8wekyb3d8bbwe": true, "cw5n1h2txyewy": true}

// storeUpdate reports whether a firewall rule is one Windows wrote for a
// Microsoft Store app that this same comparison shows being updated: the app
// was installed before at another version and is now at the rule's version.
// A newly installed app's rule still counts.
func storeUpdate(name string, prev, cur *snapshot.Snapshot) bool {
	m := storeRule.FindStringSubmatch(name)
	if m == nil || !microsoftPublishers[m[3]] {
		return false
	}
	was, is := versionsOf(prev, m[1]), versionsOf(cur, m[1])
	return len(was) > 0 && !was[m[2]] && is[m[2]]
}

func versionsOf(s *snapshot.Snapshot, program string) map[string]bool {
	out := map[string]bool{}
	for _, row := range s.Rows("programs") {
		if strings.EqualFold(row["name"], program) {
			out[row["version"]] = true
		}
	}
	return out
}

func (p *pass) protection(c drift.Change) {
	if p.handover != "" && c.Table == "security_products" && defenderOff(c) {
		p.put("av-handover", "Microsoft Defender Antivirus switched off when "+p.handover+" was installed in the same days and registered as the antivirus")
		return
	}
	// A drive that is not there any more took its row with it: unplugging a
	// USB drive is not a protection going away. The drive Windows runs from
	// cannot be unplugged, so its row going away still counts.
	if c.Table == "bitlocker" && c.Kind == "removed" && !strings.EqualFold(c.Row["drive_letter"], "C:") {
		return
	}
	p.put("protection", c.Line())
}

func isDefender(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "microsoft defender") || strings.Contains(n, "windows defender")
}

// defenderOff reports whether a change is Microsoft Defender Antivirus going
// from On to anything else.
func defenderOff(c drift.Change) bool {
	return c.Kind == "changed" && isDefender(c.Row["name"]) && c.Was != nil &&
		strings.EqualFold(c.Was["state"], "On") && !strings.EqualFold(c.Row["state"], "On")
}

// trailingVersion is a version at the end of a program's name ("Malwarebytes
// version 5.8.2.430", "App 2.1").
var trailingVersion = regexp.MustCompile(`(?i)\s+(version\s+)?v?\d+(\.\d+)*$`)

// handover names the antivirus that this comparison shows being installed and
// taking over from Microsoft Defender, or "". All of these must hold, because
// a tool that switches Defender off can register a made-up antivirus with
// Security Center, and the name it gives is its own choice:
//   - the other antivirus is new to Security Center, On, and up to date;
//   - its name is not Microsoft's or Windows';
//   - an installed program of exactly that name (a version after it aside),
//     or by a maker of exactly that name, was added or updated;
//   - a service was added.
func handover(changes []drift.Change) string {
	var av string
	service := false
	for _, c := range changes {
		switch {
		case c.Table == "services" && c.Kind == "added":
			service = true
		case c.Table == "security_products" && c.Kind == "added" && strings.EqualFold(c.Row["type"], "Antivirus") &&
			strings.EqualFold(c.Row["state"], "On") && c.Row["signatures_up_to_date"] == "1" && !isDefender(c.Row["name"]):
			av = strings.TrimSpace(c.Row["name"])
		}
	}
	low := strings.ToLower(av)
	if av == "" || !service || strings.HasPrefix(low, "microsoft") || strings.HasPrefix(low, "windows") {
		return ""
	}
	for _, c := range changes {
		if c.Table != "programs" || c.Kind == "removed" {
			continue
		}
		if strings.EqualFold(trailingVersion.ReplaceAllString(strings.TrimSpace(c.Row["name"]), ""), av) || strings.EqualFold(strings.TrimSpace(c.Row["publisher"]), av) {
			return av
		}
	}
	return ""
}
