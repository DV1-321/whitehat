package assess

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// backupRun assesses the fixture environment with host's newest inventory
// given the tables in tables, and returns its backup findings and check.
func backupRun(t *testing.T, host string, tables map[string][]map[string]string) (map[string]Finding, Check) {
	t.Helper()
	return findingsAndCheck(tablesRun(t, host, tables), host, "backup/", "backups")
}

// findingsAndCheck is the findings of host whose key starts with kind, and its
// check of that name.
func findingsAndCheck(res *Result, host, kind, check string) (map[string]Finding, Check) {
	out := map[string]Finding{}
	for _, f := range res.Findings {
		if strings.HasPrefix(f.Key, kind+host+"/") {
			out[f.Key] = f
		}
	}
	var ch Check
	for _, c := range res.Checks {
		if c.Host == host && c.Name == check {
			ch = c
		}
	}
	return out, ch
}

// tablesRun assesses the fixture environment with host's newest inventory
// given the tables in tables.
func tablesRun(t *testing.T, host string, tables map[string][]map[string]string) *Result {
	t.Helper()
	return tablesRunWith(t, host, tables, nil)
}

// tablesRunWith is tablesRun with kept inventories.
func tablesRunWith(t *testing.T, host string, tables map[string][]map[string]string, history map[string][]*snapshot.Snapshot) *Result {
	t.Helper()
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	if err != nil {
		t.Fatal(err)
	}
	s := *snaps[host]
	s.Tables = map[string]snapshot.Table{}
	for k, v := range snaps[host].Tables {
		s.Tables[k] = v
	}
	for k, rows := range tables {
		s.Tables[k] = snapshot.Table{Rows: rows}
	}
	snaps[host] = &s
	return Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), History: history, Now: Now})
}

func evTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func unixStr(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }

func TestBackupsWindows(t *testing.T) {
	user := `HKEY_USERS\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
	system := `HKEY_USERS\S-1-5-18\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
	restore := []map[string]string{{"eventid": "8194", "n": "20", "first": evTime(Now.Add(-40 * 24 * time.Hour)), "last": evTime(Now.Add(-2 * 24 * time.Hour))}}

	// Restore points only: no backup kept away, and it says why they do not count.
	got, ch := backupRun(t, "winbox", map[string][]map[string]string{
		"backup_events": {}, "file_history": {}, "restore_points": restore,
		"onedrive_folders": {{"key": system, "name": "Personal", "place": "onedrive"}}, // the system's own: not a person's
	})
	f, ok := got["backup/winbox/none"]
	if !ok || f.Severity != "medium" || !strings.Contains(f.Detail, "restore points") || !strings.Contains(f.Detail, "deletes those first") ||
		len(f.Fixes) != 1 || f.Fixes[0] != (Fix{"open-settings", "backup"}) || !f.FixesPartial || ch.Status != "fail" {
		t.Errorf("restore points only: %+v %+v", f, ch)
	}

	// Documents in OneDrive: an online copy all the time.
	got, ch = backupRun(t, "winbox", map[string][]map[string]string{
		"backup_events": {}, "file_history": {}, "restore_points": restore,
		"onedrive_folders": {{"key": user, "name": "Personal", "place": "onedrive"}, {"key": user, "name": "Desktop", "place": "local"}},
	})
	if len(got) != 0 || ch.Status != "pass" || !strings.Contains(ch.Note, "OneDrive (Documents)") {
		t.Errorf("OneDrive: %v %+v", got, ch)
	}

	// Windows Backup ten days ago, and a failure since: stopped.
	got, ch = backupRun(t, "winbox", map[string][]map[string]string{
		"backup_events": {{"eventid": "4", "last": evTime(Now.Add(-10 * 24 * time.Hour))}, {"eventid": "5", "last": evTime(Now.Add(-time.Hour))}},
		"file_history":  {}, "onedrive_folders": {},
	})
	f, ok = got["backup/winbox/stale"]
	if !ok || f.Severity != "medium" || !strings.Contains(f.Title, "10 days old") || !strings.Contains(f.Detail, "the last one failed") || f.Facts["days"] != "10" {
		t.Errorf("stopped: %+v %+v", f, ch)
	}

	// File History set up and written yesterday.
	got, ch = backupRun(t, "winbox", map[string][]map[string]string{
		"backup_events": {}, "onedrive_folders": {},
		"file_history": {
			{"path": `C:\Users\alice\AppData\Local\Microsoft\Windows\FileHistory\Configuration\Config1.xml`, "mtime": unixStr(Now.Add(-90 * 24 * time.Hour))},
			{"path": `C:\Users\alice\AppData\Local\Microsoft\Windows\FileHistory\Configuration\Catalog1.edb`, "mtime": unixStr(Now.Add(-24 * time.Hour))},
		},
	})
	if len(got) != 0 || ch.Status != "pass" {
		t.Errorf("File History: %v %+v", got, ch)
	}

	// An inventory from before backups were read: nothing is said.
	if got, ch := backupRun(t, "winbox", nil); len(got) != 0 || ch.Status != "" {
		t.Errorf("old inventory: %v %+v", got, ch)
	}
}

func TestBackupsLinux(t *testing.T) {
	// Timeshift alone keeps its snapshots on the same disk. pvebox is critical,
	// so the finding is a step higher.
	got, _ := backupRun(t, "pvebox", map[string][]map[string]string{
		"backup_timers":    {},
		"backup_snapshots": {{"path": "/timeshift/snapshots/2026-11-29_10-00-01", "mtime": unixStr(Now.Add(-24 * time.Hour)), "type": "directory"}},
	})
	if f, ok := got["backup/pvebox/none"]; !ok || f.Severity != "high" || !strings.Contains(f.Detail, "Timeshift") || len(f.Fixes) != 0 {
		t.Errorf("timeshift only: %+v", got)
	}
	// A restic timer that runs.
	got, ch := backupRun(t, "pvebox", map[string][]map[string]string{
		"backup_timers":    {{"id": "restic-backup.timer", "active_state": "active"}, {"id": "borg.timer", "active_state": "inactive"}},
		"backup_snapshots": {},
	})
	if len(got) != 0 || ch.Status != "pass" || !strings.Contains(ch.Note, "restic-backup.timer") || strings.Contains(ch.Note, "borg") {
		t.Errorf("restic: %v %+v", got, ch)
	}
}

func TestMacBackups(t *testing.T) {
	s := &snapshot.Snapshot{Platform: "darwin", Tables: map[string]snapshot.Table{
		"time_machine":       {Rows: []map[string]string{{"destination_id": "A", "last": unixStr(Now.Add(-40 * 24 * time.Hour))}, {"destination_id": "B", "last": unixStr(Now.Add(-50 * 24 * time.Hour))}}},
		"time_machine_disks": {Rows: []map[string]string{{"destination_id": "A", "encryption": "Encrypted"}, {"destination_id": "B", "encryption": "Unencrypted"}}},
	}}
	b, ok := macBackups(s)
	if !ok || len(b) != 1 || !b[0].away || b[0].last.Sub(Now.Add(-40*24*time.Hour)).Abs() > time.Second || !strings.Contains(b[0].note, "not all encrypted") {
		t.Errorf("%+v", b)
	}
	s.Tables["time_machine"] = snapshot.Table{}
	s.Tables["time_machine_disks"] = snapshot.Table{}
	if b, ok := macBackups(s); !ok || len(b) != 0 {
		t.Errorf("no disks: %+v", b)
	}
}
