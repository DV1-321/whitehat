package assess

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// Backups: what is left after ransomware is a copy it could not reach. The
// collector reads, per system, the backups it can tell apart without opening
// any (internal/collect): on Windows when Windows Backup last finished or
// failed, whether File History is set up and when it last wrote its list,
// whether Documents, Desktop and Pictures are kept in OneDrive, and when a
// restore point was last made; on Linux the timers of the common backup
// tools and the dates of Timeshift's and Snapper's snapshot folders; on
// macOS when Time Machine last finished a backup to each of its disks.
//
// A copy on the computer's own disk (a restore point, a Snapper snapshot) is
// no backup against ransomware: it deletes those first. So the finding asks
// for a copy kept somewhere else, and for one that is recent.

// BackupStale is how old the newest backup kept away from the computer may
// be before whitehat says the backups stopped.
const BackupStale = 7 * 24 * time.Hour

// backupSource is one kind of backup found on a host.
type backupSource struct {
	name   string
	away   bool      // the copies are kept off this computer's own disk, or online
	last   time.Time // the newest copy; zero when not known
	steady bool      // copies are made all the time (OneDrive), or the newest is not readable
	note   string
}

// backups turns a host's backups into findings: none kept away from the
// computer, or the newest of them too old.
func (r *run) backups(h charter.Host, s *snapshot.Snapshot) {
	const name = "backups"
	var srcs []backupSource
	var read bool
	switch s.Platform {
	case "windows":
		srcs, read = windowsBackups(s)
	case "linux":
		srcs, read = linuxBackups(s)
	case "darwin":
		srcs, read = macBackups(s)
	}
	if !read {
		return // an inventory from a whitehat that did not read backups yet
	}
	now := r.in.Now
	var away, near []backupSource
	for _, b := range srcs {
		if b.away {
			away = append(away, b)
		} else {
			near = append(near, b)
		}
	}
	newest, steady := time.Time{}, false
	for _, b := range away {
		steady = steady || b.steady
		if b.last.After(newest) {
			newest = b.last
		}
	}
	var lines []string
	for _, b := range srcs {
		l := b.name
		switch {
		case !b.last.IsZero():
			l += ": newest " + b.last.UTC().Format("2006-01-02")
		case b.steady:
			l += ": copies all the time"
		}
		if !b.away {
			l += " (on this computer's own disk)"
		}
		if b.note != "" {
			l += "; " + b.note
		}
		lines = append(lines, l)
	}
	ev := r.backupEv(s)
	keep := "If " + h.Name + " is backed up in a way whitehat cannot see (a backup server, a NAS job, Proxmox Backup Server, a cloud backup program), answer \"I expect this\"."
	switch {
	case len(away) == 0:
		detail := h.Name + " has no backup that whitehat can see kept away from its own disk. Ransomware encrypts every file it can reach and then asks for money; without a copy it could not reach, the files are gone or the money is paid. The same holds for a disk that dies or a laptop that is stolen."
		if len(near) > 0 {
			detail += " It does keep copies on its own disk:\n- " + strings.Join(lines, "\n- ") + "\nRansomware deletes those first, so they help against a mistake, not against an attack."
		}
		r.add(Finding{
			Key: "backup/" + h.Name + "/none", Host: h.Name, Category: "backup", Severity: bump("medium", h.Criticality, "high"),
			Title:          "No backup of " + h.Name + " is kept away from it",
			Detail:         detail,
			Recommendation: backupHowTo(s.Platform, h.Name) + " " + keep,
			Evidence:       ev,
			Substance:      []string{"no backup of " + h.Name + " is kept away from it"},
			Fixes:          backupFixes(s.Platform),
			// Opening the settings makes no backup by itself.
			FixesPartial: backupFixes(s.Platform) != nil,
		})
		r.check(h.Name, name, "fail", "no backup kept away from the computer")
	case !steady && (newest.IsZero() || now.Sub(newest) > BackupStale):
		age := "never finished, as far as the records reach"
		days := 0
		if !newest.IsZero() {
			days = int(now.Sub(newest) / (24 * time.Hour))
			age = "the newest is " + plural(days, "day", "days") + " old (" + newest.UTC().Format("2006-01-02") + ")"
		}
		sev := "medium"
		if newest.IsZero() || now.Sub(newest) > 30*24*time.Hour {
			sev = "high"
		}
		r.add(Finding{
			Key: "backup/" + h.Name + "/stale", Host: h.Name, Category: "backup", Severity: bump(sev, h.Criticality, "critical"),
			Title: "The backups of " + h.Name + " stopped: " + age,
			Detail: h.Name + " is set up to keep backups away from its own disk, but " + age + ":\n- " + strings.Join(lines, "\n- ") +
				"\nA backup that stopped protects only what was there when it stopped. Common reasons: the backup disk is no longer plugged in, it is full, or a password for the backup place changed.",
			Recommendation: backupRestart(s.Platform) + " " + keep,
			Evidence:       ev,
			Facts:          map[string]string{"newest": dateOr(newest), "days": strconv.Itoa(days)},
			Substance:      []string{"the backups of " + h.Name + " stopped"},
			Fixes:          backupFixes(s.Platform),
			FixesPartial:   backupFixes(s.Platform) != nil,
		})
		r.check(h.Name, name, "fail", age)
	default:
		r.check(h.Name, name, "pass", strings.Join(lines, "; "))
	}
}

// backupFixes is the press that opens the system's own backup settings, where
// a person chooses where the copies go: whitehat cannot choose that.
func backupFixes(platform string) []Fix {
	switch platform {
	case "windows", "darwin":
		return []Fix{{"open-settings", "backup"}}
	}
	return nil
}

// backupHowTo says how to start keeping a backup away from the computer.
func backupHowTo(platform, host string) string {
	switch platform {
	case "windows":
		return "Plug in a USB disk and press Fix this: it opens Windows' backup settings, where you choose the disk (File History, \"Add a drive\") or keep your folders in OneDrive. Keep the disk unplugged between backups if you can: ransomware encrypts a disk it can reach."
	case "darwin":
		return "Plug in a USB disk and press Fix this: it opens Time Machine's settings, where you add the disk as a backup disk and let it encrypt the backups."
	}
	return "Set up a backup tool that copies " + host + "'s files to another machine or a disk that is not always attached, and that runs by itself: restic, Borg or Déjà Dup, started by a systemd timer, are common. Timeshift and Snapper alone keep their snapshots on the same disk."
}

// backupRestart says how to get stopped backups going again.
func backupRestart(platform string) string {
	switch platform {
	case "windows":
		return "Plug the backup disk in, or check that the backup place still has room and that its password still works; then press Fix this to open the backup settings and start one by hand."
	case "darwin":
		return "Plug the Time Machine disk in, or check it has room; then press Fix this to open Time Machine's settings and choose Back Up Now."
	}
	return "Check the backup tool's log (journalctl -u <its timer's service>) for why it stopped, and run it once by hand."
}

// backupEv names the tables a backup finding rests on.
func (r *run) backupEv(s *snapshot.Snapshot) []string {
	var ev []string
	for _, t := range []string{"backup_events", "file_history", "onedrive_folders", "restore_points", "backup_timers", "backup_snapshots", "time_machine", "time_machine_disks"} {
		if s.Has(t) {
			ev = append(ev, r.snapEv(s, t))
		}
	}
	return ev
}

func windowsBackups(s *snapshot.Snapshot) ([]backupSource, bool) {
	if !s.Has("backup_events") && !s.Has("file_history") && !s.Has("onedrive_folders") {
		return nil, false
	}
	var out []backupSource
	var ok, failed time.Time
	for _, row := range s.Rows("backup_events") {
		t, _ := time.Parse(time.RFC3339Nano, row["last"])
		switch row["eventid"] {
		case "4":
			ok = t
		case "5":
			failed = t
		}
	}
	if !ok.IsZero() || !failed.IsZero() {
		b := backupSource{name: "Windows Backup", away: true, last: ok}
		if failed.After(ok) {
			b.note = "the last one failed, on " + failed.UTC().Format("2006-01-02")
		}
		out = append(out, b)
	}
	// File History: its settings exist once it is set up; its catalogue is
	// written after each run.
	set, catalog := false, time.Time{}
	for _, row := range s.Rows("file_history") {
		p := strings.ToLower(row["path"])
		switch {
		case strings.HasSuffix(p, `\config1.xml`):
			set = true
		case strings.HasSuffix(p, `\catalog1.edb`):
			if t := unixTime(row["mtime"]); t.After(catalog) {
				catalog = t
			}
		}
	}
	if set {
		out = append(out, backupSource{name: "File History", away: true, last: catalog})
	}
	// OneDrive keeps an online copy, with earlier versions, of the folders
	// moved into it: of real accounts only (S-1-5-21-...).
	folders := map[string]bool{}
	for _, row := range s.Rows("onedrive_folders") {
		if row["place"] == "onedrive" && strings.Contains(strings.ToUpper(row["key"]), `\S-1-5-21-`) {
			folders[map[string]string{"Personal": "Documents", "Desktop": "Desktop", "My Pictures": "Pictures"}[row["name"]]] = true
		}
	}
	if len(folders) > 0 {
		var names []string
		for f := range folders {
			if f != "" {
				names = append(names, f)
			}
		}
		sort.Strings(names)
		out = append(out, backupSource{name: "OneDrive (" + strings.Join(names, ", ") + ")", away: true, steady: true, note: "other folders are not in it"})
	}
	var rp time.Time
	for _, row := range s.Rows("restore_points") {
		if row["eventid"] == "8194" {
			rp, _ = time.Parse(time.RFC3339Nano, row["last"])
		}
	}
	if !rp.IsZero() {
		out = append(out, backupSource{name: "restore points", last: rp})
	}
	return out, true
}

func linuxBackups(s *snapshot.Snapshot) ([]backupSource, bool) {
	if !s.Has("backup_timers") && !s.Has("backup_snapshots") {
		return nil, false
	}
	var out []backupSource
	for _, row := range s.Rows("backup_timers") {
		if row["active_state"] != "active" {
			continue
		}
		id := row["id"]
		local := strings.Contains(id, "timeshift") || strings.Contains(id, "snapper")
		if local {
			continue // their snapshots are read below
		}
		out = append(out, backupSource{name: "the backup timer " + id, away: true, steady: true, note: "whitehat cannot see when it last ran or where it copies to"})
	}
	var ts, sn time.Time
	for _, row := range s.Rows("backup_snapshots") {
		t := unixTime(row["mtime"])
		if strings.HasPrefix(row["path"], "/.snapshots/") {
			if t.After(sn) {
				sn = t
			}
		} else if t.After(ts) {
			ts = t
		}
	}
	if !ts.IsZero() {
		out = append(out, backupSource{name: "Timeshift", last: ts})
	}
	if !sn.IsZero() {
		out = append(out, backupSource{name: "Snapper", last: sn})
	}
	return out, true
}

func macBackups(s *snapshot.Snapshot) ([]backupSource, bool) {
	if !s.Has("time_machine") && !s.Has("time_machine_disks") {
		return nil, false
	}
	var last time.Time
	for _, row := range s.Rows("time_machine") {
		if t := unixTime(row["last"]); t.After(last) {
			last = t
		}
	}
	disks := len(s.Rows("time_machine_disks"))
	if disks == 0 && last.IsZero() {
		return nil, true
	}
	b := backupSource{name: "Time Machine", away: true, last: last}
	if disks > 0 {
		b.note = plural(disks, "backup disk", "backup disks")
		for _, row := range s.Rows("time_machine_disks") {
			if e := strings.TrimSpace(row["encryption"]); e != "" && !strings.EqualFold(e, "Encrypted") {
				b.note += ", not all encrypted"
				break
			}
		}
	}
	return []backupSource{b}, true
}
