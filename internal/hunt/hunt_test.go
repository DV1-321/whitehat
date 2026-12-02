package hunt

import (
	"strings"
	"testing"
	"time"

	"whitehat/internal/snapshot"
)

var day0 = time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)

type rows = []map[string]string

func snap(day int, tables map[string]rows) *snapshot.Snapshot {
	s := &snapshot.Snapshot{Host: "pc", Platform: "windows", CollectedAt: day0.AddDate(0, 0, day), Tables: map[string]snapshot.Table{}}
	s.SHA256 = s.CollectedAt.String()
	s.Collector.Version = "1"
	for name, r := range tables {
		s.Tables[name] = snapshot.Table{Rows: r}
	}
	return s
}

func base() map[string]rows {
	return map[string]rows{
		"admins":          {{"username": "dana", "groupname": "Administrators"}},
		"users":           {{"username": "dana"}},
		"listening_ports": {{"port": "445", "protocol": "6", "address": "0.0.0.0", "process": "System"}},
		"services":        {{"name": "Spooler", "start_type": "AUTO_START"}},
		"firewall_rules":  {},
		"security_center": {{"antivirus": "Good", "firewall": "Good"}},
	}
}

func with(change func(t map[string]rows)) map[string]rows {
	t := base()
	change(t)
	return t
}

func temp(p string) bool { return strings.Contains(strings.ToLower(p), `\temp\`) }

func analyze(now time.Time, alerts []Alert, list ...*snapshot.Snapshot) *HostReport {
	return Analyze(map[string][]*snapshot.Snapshot{"pc": list}, alerts, Options{Now: now, Temp: temp})["pc"]
}

// One small sign per day: no two-snapshot comparison is alarming, the week is.
func TestSlowPatternAcrossDays(t *testing.T) {
	d1 := with(func(t map[string]rows) { t["users"] = append(t["users"], map[string]string{"username": "svc_update"}) })
	d2 := with(func(t map[string]rows) {
		t["users"] = d1["users"]
		t["security_center"] = rows{{"antivirus": "Poor", "firewall": "Good"}}
	})
	d4 := with(func(t map[string]rows) {
		t["users"], t["security_center"] = d2["users"], d2["security_center"]
		t["admins"] = append(t["admins"], map[string]string{"username": "svc_update", "groupname": "Administrators"})
	})
	rep := analyze(day0.AddDate(0, 0, 5), nil, snap(0, base()), snap(1, d1), snap(2, d2), snap(4, d4))
	if len(rep.Signals) != 3 {
		t.Fatalf("signals = %+v", rep.Signals)
	}
	p := rep.Pattern
	if p == nil || !rep.Current {
		t.Fatalf("no current pattern: %+v", rep)
	}
	if p.Score != 6 || strings.Join(p.Kinds, ",") != "new-account,new-admin,protection" || p.Strong() {
		t.Errorf("pattern = score %d kinds %v", p.Score, p.Kinds)
	}
	if !p.From.Equal(day0.AddDate(0, 0, 1)) || !p.To.Equal(day0.AddDate(0, 0, 4)) {
		t.Errorf("window = %s to %s", p.From, p.To)
	}
	if l := p.Signals[0].Line(); !strings.Contains(l, "between 2026-11-01 and 2026-11-02") || !strings.Contains(l, "svc_update") {
		t.Errorf("line = %q", l)
	}
	if p.Signals[2].Source == nil {
		t.Error("the snapshot that shows the sign is not recorded")
	}
}

// Installing a program adds a service, a port, an account and a firewall
// rule. That is four small signs and must stay below the threshold.
func TestSoftwareInstallIsNotAPattern(t *testing.T) {
	d1 := with(func(t map[string]rows) {
		t["users"] = append(t["users"], map[string]string{"username": "postgres"})
		t["services"] = append(t["services"], map[string]string{"name": "postgresql", "start_type": "AUTO_START"})
		t["listening_ports"] = append(t["listening_ports"], map[string]string{"port": "5432", "protocol": "6", "address": "0.0.0.0", "process": "postgres.exe", "process_path": `C:\Program Files\PostgreSQL\bin\postgres.exe`})
		t["firewall_rules"] = rows{{"name": "PostgreSQL", "action": "Allow", "app_name": "postgres.exe"}}
	})
	rep := analyze(day0.AddDate(0, 0, 2), nil, snap(0, base()), snap(1, d1))
	if len(rep.Signals) != 4 || rep.Pattern != nil {
		t.Errorf("signals %d, pattern %+v", len(rep.Signals), rep.Pattern)
	}
}

// The same kind of sign twice counts once; signs more than a week apart do
// not count together.
func TestKindsCountOnceAndWindowLimits(t *testing.T) {
	a := with(func(t map[string]rows) {
		t["admins"] = append(t["admins"], map[string]string{"username": "a", "groupname": "Administrators"})
	})
	b := with(func(t map[string]rows) {
		t["admins"] = append(a["admins"], map[string]string{"username": "b", "groupname": "Administrators"})
	})
	if rep := analyze(day0.AddDate(0, 0, 3), nil, snap(0, base()), snap(1, a), snap(2, b)); rep.Pattern != nil {
		t.Errorf("two new administrators alone made a pattern: %+v", rep.Pattern)
	}
	late := with(func(t map[string]rows) {
		t["admins"] = a["admins"]
		t["security_center"] = rows{{"antivirus": "Poor", "firewall": "Good"}}
	})
	if rep := analyze(day0.AddDate(0, 0, 13), nil, snap(0, base()), snap(1, a), snap(12, late)); rep.Pattern != nil {
		t.Errorf("signs eleven days apart made a pattern: %+v", rep.Pattern)
	}
	if rep := analyze(day0.AddDate(0, 0, 7), nil, snap(0, base()), snap(1, a), snap(6, late)); rep.Pattern == nil || rep.Pattern.Score != 5 {
		t.Errorf("signs five days apart: %+v", rep.Pattern)
	}
}

// An account that appears and is gone again, a listener in a temporary
// folder, and warnings from the live watch all join the timeline.
func TestCameAndWentTempListenerAndWatch(t *testing.T) {
	d1 := with(func(t map[string]rows) { t["users"] = append(t["users"], map[string]string{"username": "tmpuser"}) })
	d3 := with(func(t map[string]rows) {
		t["listening_ports"] = append(t["listening_ports"],
			map[string]string{"port": "4444", "protocol": "6", "address": "0.0.0.0", "process": "x.exe", "process_path": `C:\Users\dana\AppData\Local\Temp\x.exe`},
			map[string]string{"port": "9000", "protocol": "6", "address": "127.0.0.1", "process": "local.exe"})
	})
	alerts := []Alert{
		{At: day0.AddDate(0, 0, 2), Host: "pc", Level: 1, Signs: []Sign{{Key: "log-cleared", What: "an event log was cleared"}}},
		{At: day0.AddDate(0, 0, 2), Host: "other", Level: 1, Signs: []Sign{{Key: "log-cleared", What: "an event log was cleared"}}},
	}
	rep := analyze(day0.AddDate(0, 0, 4), alerts, snap(0, base()), snap(1, d1), snap(3, d3))
	kinds := map[string]string{}
	for _, s := range rep.Signals {
		kinds[s.Kind] = s.Detail
	}
	if !strings.Contains(kinds["came-and-went"], "tmpuser") || !strings.Contains(kinds["temp-listener"], "port 4444") || kinds["watch:log-cleared"] == "" {
		t.Fatalf("signals = %+v", rep.Signals)
	}
	if _, ok := kinds["new-listener"]; ok {
		t.Error("a loopback or temporary-folder listener was also counted as an ordinary new port")
	}
	if p := rep.Pattern; p == nil || p.Score != 9 || !p.Strong() { // account 1 + watch 2 + came-and-went 3 + temp listener 3
		t.Errorf("pattern = %+v", p)
	}
}

// A pattern whose newest sign is older than Recent is kept on the timeline
// but is no longer current; a table that stops being readable is a sign.
func TestOldPatternAndBlindSpot(t *testing.T) {
	a := with(func(t map[string]rows) {
		t["admins"] = append(t["admins"], map[string]string{"username": "a", "groupname": "Administrators"})
		t["security_center"] = rows{{"antivirus": "Poor", "firewall": "Good"}}
	})
	rep := analyze(day0.AddDate(0, 0, 20), nil, snap(0, base()), snap(1, a))
	if rep.Pattern == nil || rep.Current {
		t.Errorf("pattern %+v current %v", rep.Pattern, rep.Current)
	}
	blind := snap(1, base())
	blind.Tables["admins"] = snapshot.Table{Error: "access denied"}
	rep = analyze(day0.AddDate(0, 0, 2), nil, snap(0, base()), blind)
	if len(rep.Signals) != 1 || rep.Signals[0].Kind != "went-blind" || rep.Signals[0].Detail != "admins" {
		t.Errorf("signals = %+v", rep.Signals)
	}
}

// Programs set to start by themselves, and decoys that stop being intact.
func TestAutostartAndDecoys(t *testing.T) {
	b := with(func(t map[string]rows) {
		t["startup_items"] = rows{{"name": "OneDrive", "source": "HKCU Run", "username": "dana", "path": `C:\Program Files\OneDrive\OneDrive.exe`}}
		t["scheduled_tasks"] = rows{}
		t["decoys"] = rows{{"path": `C:\docs\passwords-backup.txt`, "status": "intact"}}
	})
	d1 := with(func(t map[string]rows) {
		t["startup_items"] = append(b["startup_items"], map[string]string{"name": "Updater", "source": "HKCU Run", "username": "dana", "path": `C:\Program Files\Tool\up.exe`})
		t["scheduled_tasks"] = rows{
			{"path": `\Sync`, "name": "Sync", "action": `C:\Users\dana\AppData\Local\Temp\s.exe`, "enabled": "1"},
			{"path": `\Off`, "name": "Off", "action": `C:\Users\dana\AppData\Local\Temp\off.exe`, "enabled": "0"}}
		t["decoys"] = b["decoys"]
	})
	d2 := with(func(t map[string]rows) {
		t["startup_items"], t["scheduled_tasks"] = d1["startup_items"], d1["scheduled_tasks"]
		t["decoys"] = rows{{"path": `C:\docs\passwords-backup.txt`, "status": "changed"}}
	})
	rep := analyze(day0.AddDate(0, 0, 4), nil, snap(0, b), snap(1, d1), snap(2, d2), snap(3, d2))
	got := map[string]string{}
	for _, s := range rep.Signals {
		if _, dup := got[s.Kind]; dup {
			t.Errorf("%s reported twice", s.Kind)
		}
		got[s.Kind] = s.Detail
	}
	if !strings.Contains(got["new-autostart"], "Updater") || !strings.Contains(got["temp-autostart"], `\Sync runs`) || strings.Contains(got["temp-autostart"], "off.exe") {
		t.Errorf("autostart signals = %v", got)
	}
	if !strings.Contains(got["decoy"], "passwords-backup.txt (changed)") {
		t.Errorf("decoy signal = %v", got)
	}
	if rep.Pattern == nil || rep.Pattern.Score != 7 {
		t.Errorf("pattern = %+v", rep.Pattern)
	}
}

// A snapshot taken without administrator rights sees less. What it could not
// read must not show up as new when the next snapshot has the rights, and a
// real change is still found against the last snapshot with the same rights.
func TestDifferentRightsAreNotCompared(t *testing.T) {
	full := with(func(t map[string]rows) {
		t["startup_items"] = rows{
			{"name": "OneDrive", "source": "HKCU Run", "username": "dana", "path": `C:\Program Files\OneDrive\OneDrive.exe`},
			{"name": "Tool", "source": "HKLM Run", "username": "SYSTEM", "path": `C:\Users\dana\AppData\Local\Temp\t.exe`}}
		t["services"] = append(t["services"], map[string]string{"name": "Backup", "start_type": "AUTO_START"})
	})
	partial := with(func(t map[string]rows) { // the same computer, seen without the rights
		t["startup_items"] = rows{{"name": "OneDrive", "source": "HKCU Run", "username": "dana", "path": `C:\Program Files\OneDrive\OneDrive.exe`}}
	})
	low := func(day int, tables map[string]rows) *snapshot.Snapshot {
		s := snap(day, tables)
		s.Warnings = []string{"not-elevated: the collector ran without administrator/root rights"}
		return s
	}
	rep := analyze(day0.AddDate(0, 0, 4), nil, snap(0, full), low(1, partial), low(2, partial), snap(3, full))
	if len(rep.Signals) != 0 || rep.Pattern != nil {
		t.Errorf("a change of rights was reported as changes on the computer: %+v", rep.Signals)
	}
	changed := with(func(t map[string]rows) {
		t["startup_items"], t["services"] = full["startup_items"], full["services"]
		t["users"] = append(t["users"], map[string]string{"username": "svc_update"})
	})
	rep = analyze(day0.AddDate(0, 0, 5), nil, snap(0, full), low(1, partial), snap(3, changed))
	if len(rep.Signals) != 1 || rep.Signals[0].Kind != "new-account" {
		t.Errorf("a real change across a snapshot without rights was missed: %+v", rep.Signals)
	}
}

func TestOneSnapshotIsQuiet(t *testing.T) {
	rep := analyze(day0, nil, snap(0, base()))
	if rep.Snapshots != 1 || len(rep.Signals) != 0 || rep.Pattern != nil {
		t.Errorf("report = %+v", rep)
	}
}
