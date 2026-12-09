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
