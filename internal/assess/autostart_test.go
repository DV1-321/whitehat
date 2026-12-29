package assess

import (
	"strings"
	"testing"

	"whitehat/internal/snapshot"
)

func TestAutostartFromTemp(t *testing.T) {
	r := runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) {
		setRows(latest["winbox"], "startup_items", []map[string]string{
			{"name": "OneDrive", "path": `C:\Program Files\Microsoft OneDrive\OneDrive.exe`, "status": "enabled"},
			{"name": "helper", "path": `C:\Users\alex\AppData\Local\Temp\helper.exe`, "status": "enabled"},
			{"name": "old", "path": `C:\Windows\Temp\old.exe`, "status": "disabled"},
		})
		setRows(latest["winbox"], "scheduled_tasks", []map[string]string{
			{"path": `\Sync`, "action": `C:\Users\Public\sync.exe`, "enabled": "1"},
			{"path": `\Off`, "action": `C:\Users\Public\off.exe`, "enabled": "0"},
		})
		setRows(latest["pvebox"], "crontab", []map[string]string{{"path": "/etc/crontab", "command": "/usr/sbin/logrotate"}})
	})
	f := find(t, r, "autostart/winbox/temp")
	if !strings.Contains(f.Detail, "helper.exe") || !strings.Contains(f.Detail, `scheduled task \Sync`) || strings.Contains(f.Detail, "old.exe") || strings.Contains(f.Detail, "off.exe") || strings.Contains(f.Detail, "OneDrive") {
		t.Errorf("detail:\n%s", f.Detail)
	}
	if !strings.Contains(f.Title, "2 programs") || len(f.Evidence) != 2 {
		t.Errorf("title %q evidence %v", f.Title, f.Evidence)
	}
	// The task has a built-in fix; the startup item, read without the place it
	// is registered in, has none. So the fix does not make the finding fixed.
	if len(f.Fixes) != 1 || !f.FixesPartial {
		t.Errorf("fixes %v, partial %v: want one fix that covers part", f.Fixes, f.FixesPartial)
	}
	absent(t, r, "autostart/pvebox/temp")
	if c := checkOf(t, r, "pvebox", "autostart"); c.Status != "pass" {
		t.Errorf("pvebox check = %s (%s)", c.Status, c.Note)
	}
}

// A Mac whose list of startup items was not read gets no all-clear: macOS
// keeps the list from a program without Full Disk Access, and osquery then
// gives no rows.
func TestAutostartUnreadOnAMac(t *testing.T) {
	mac := func(change func(s *snapshot.Snapshot)) Check {
		t.Helper()
		r := runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) {
			s := latest["pvebox"]
			s.Platform = "darwin"
			setRows(s, "crontab", []map[string]string{{"path": "/etc/crontab", "command": "/usr/sbin/logrotate"}})
			change(s)
		})
		return checkOf(t, r, "pvebox", "autostart")
	}
	c := mac(func(s *snapshot.Snapshot) { setRows(s, "startup_items", []map[string]string{}) })
	if c.Status != "skip" || !strings.Contains(c.Note, "came back empty") || !strings.Contains(c.Note, "Full Disk Access") || !strings.Contains(c.Note, "The 1 entries in crontab are fine") {
		t.Errorf("an empty list: %s (%s)", c.Status, c.Note)
	}
	c = mac(func(s *snapshot.Snapshot) {
		s.Tables["startup_items"] = snapshot.Table{Error: "Error traversing BTM directory: Operation not permitted"}
	})
	if c.Status != "skip" || !strings.Contains(c.Note, "could not be read (Error traversing BTM directory: Operation not permitted)") {
		t.Errorf("a refused list: %s (%s)", c.Status, c.Note)
	}
	// What the other lists show is still reported.
	c = mac(func(s *snapshot.Snapshot) {
		setRows(s, "startup_items", []map[string]string{})
		setRows(s, "crontab", []map[string]string{{"path": "/etc/crontab", "command": "/private/tmp/agent"}})
	})
	if c.Status != "fail" {
		t.Errorf("a cron job from /private/tmp beside an unread list: %s (%s)", c.Status, c.Note)
	}
	// The launch items say what the agents and daemons start, also where the
	// list of startup items was kept from whitehat.
	c = mac(func(s *snapshot.Snapshot) {
		setRows(s, "startup_items", []map[string]string{})
		setRows(s, "launch_items", []map[string]string{
			{"label": "com.example.updater", "path": "/Library/LaunchDaemons/com.example.updater.plist", "program": "/Library/Example/updater", "disabled": "0"},
			{"label": "com.example.off", "path": "/Library/LaunchAgents/com.example.off.plist", "program": "/private/tmp/off", "disabled": "1"}})
	})
	if c.Status != "skip" || !strings.Contains(c.Note, "the items that open at sign-in were not checked") || !strings.Contains(c.Note, "launch_items") {
		t.Errorf("launch items beside an unread list: %s (%s)", c.Status, c.Note)
	}
	r := runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) {
		s := latest["pvebox"]
		s.Platform = "darwin"
		setRows(s, "startup_items", []map[string]string{})
		setRows(s, "launch_items", []map[string]string{{"label": "com.apple.helper", "path": "/Users/pat/Library/LaunchAgents/com.apple.helper.plist", "program": "/Users/Shared/.h/run.sh", "disabled": ""}})
	})
	if c := checkOf(t, r, "pvebox", "autostart"); c.Status != "fail" {
		t.Errorf("a launch agent that runs a script from /Users/Shared: %s (%s)", c.Status, c.Note)
	}
	if f := find(t, r, "autostart/pvebox/temp"); !strings.Contains(f.Detail, "launch item com.apple.helper runs /Users/Shared/.h/run.sh") {
		t.Errorf("the finding does not name the launch item: %s", f.Detail)
	}
	// A list that was read is judged as before, and so is an empty one
	// elsewhere: a Windows computer can have none.
	c = mac(func(s *snapshot.Snapshot) {
		setRows(s, "startup_items", []map[string]string{{"name": "a", "path": "/Library/LaunchDaemons/a.plist", "status": "enabled"}})
	})
	if c.Status != "pass" || !strings.Contains(c.Note, "2 entries") {
		t.Errorf("a list that was read: %s (%s)", c.Status, c.Note)
	}
	r = runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) {
		setRows(latest["winbox"], "startup_items", []map[string]string{})
	})
	if c := checkOf(t, r, "winbox", "autostart"); c.Status != "pass" {
		t.Errorf("an empty list on Windows: %s (%s)", c.Status, c.Note)
	}
	for path, want := range map[string]bool{"/private/tmp/agent": true, "/private/var/tmp/x": true, "/Users/Shared/x.sh": true, "/var/folders/ab/cd/T/x": true,
		"/Users/alex/Library/x": false, "/Applications/A.app/Contents/MacOS/A": false, `C:\Users\Shared Files\a.exe`: false} {
		if runsFromTemp(path) != want {
			t.Errorf("runsFromTemp(%q) = %v", path, !want)
		}
	}
}

func TestDecoyFindings(t *testing.T) {
	r := runWithHistory(t, func(latest, previous map[string]*snapshot.Snapshot) {
		setRows(latest["winbox"], "decoys", []map[string]string{
			{"path": `C:\docs\passwords-backup.txt`, "status": "changed"},
			{"path": `C:\docs\bank-logins.csv`, "status": "intact"},
		})
		// pvebox listed decoys last time and lists none now.
		setRows(previous["pvebox"], "decoys", []map[string]string{{"path": "/root/passwords-backup.txt", "status": "intact"}})
	})
	f := find(t, r, "decoy/winbox/touched")
	if f.Severity != "high" || !strings.Contains(f.Title, "1 decoy file on winbox") || !strings.Contains(f.Detail, "passwords-backup.txt (changed)") || strings.Contains(f.Detail, "bank-logins") {
		t.Errorf("finding: %s %q\n%s", f.Severity, f.Title, f.Detail)
	}
	if g := find(t, r, "decoy/pvebox/list"); g.Severity != "medium" {
		t.Errorf("list finding severity = %s", g.Severity)
	}

	r = runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) {
		setRows(latest["winbox"], "decoys", []map[string]string{{"path": `C:\docs\bank-logins.csv`, "status": "intact"}})
	})
	absent(t, r, "decoy/winbox/touched")
	if c := checkOf(t, r, "winbox", "decoys"); c.Status != "pass" {
		t.Errorf("check = %s (%s)", c.Status, c.Note)
	}
}
