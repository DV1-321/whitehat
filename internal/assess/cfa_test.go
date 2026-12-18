package assess

import (
	"strings"
	"testing"
	"time"

	"whitehat/internal/snapshot"
)

func TestControlledFolders(t *testing.T) {
	const local = `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access`
	const policy = `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access`
	mode := func(key, v string) []map[string]string {
		return []map[string]string{{"key": key, "name": "EnableControlledFolderAccess", "data": v}}
	}
	defenderOnly := []map[string]string{{"type": "Antivirus", "name": "Microsoft Defender Antivirus", "state": "On"}}
	kept := func(ago time.Duration, v string) *snapshot.Snapshot {
		return &snapshot.Snapshot{Host: "winbox", Platform: "windows", CollectedAt: Now.Add(-ago),
			Tables: map[string]snapshot.Table{"ransomware_protection": {Rows: mode(local, v)}}}
	}
	run := func(tables map[string][]map[string]string, history []*snapshot.Snapshot) (map[string]Finding, Check) {
		t.Helper()
		if tables["security_products"] == nil {
			tables["security_products"] = defenderOnly
		}
		return findingsAndCheck(tablesRunWith(t, "winbox", tables, map[string][]*snapshot.Snapshot{"winbox": history}), "winbox", "ransomware/", "Controlled folder access")
	}
	day := 24 * time.Hour

	// Off (or never set): the first step, audit mode.
	got, ch := run(map[string][]map[string]string{"ransomware_protection": nil}, nil)
	f, ok := got["ransomware/winbox/cfa-off"]
	if !ok || ch.Status != "fail" || len(f.Fixes) != 1 || f.Fixes[0] != (Fix{"control", "cfa-audit"}) || f.Severity != "low" {
		t.Errorf("off: %+v %+v", f, ch)
	}

	// Audit mode for three days: nothing to do yet.
	got, ch = run(map[string][]map[string]string{"ransomware_protection": mode(local, "2")}, []*snapshot.Snapshot{kept(3*day, "2")})
	if len(got) != 0 || ch.Status != "pass" || !strings.Contains(ch.Note, "after two weeks") {
		t.Errorf("three days: %v %+v", keysOf(got), ch)
	}

	// Audit mode for 20 days, unbroken: the second step, with what it noted.
	events := []map[string]string{{"eventid": "1124", "n": "4", "first": evTime(Now.Add(-9 * day)), "last": evTime(Now.Add(-day))}}
	history := []*snapshot.Snapshot{kept(40*day, "0"), kept(20*day, "2"), kept(10*day, "2"), kept(day, "2")}
	got, ch = run(map[string][]map[string]string{"ransomware_protection": mode(local, "2"), "events_defender": events}, history)
	f, ok = got["ransomware/winbox/cfa-audit"]
	if !ok || ch.Status != "fail" || f.Fixes[0] != (Fix{"control", "cfa-on"}) || f.Facts["noted"] != "4" || !strings.Contains(f.Detail, "4 changes it would have stopped") ||
		!strings.Contains(f.Title, "20 days") {
		t.Errorf("20 days: %+v %+v", f, ch)
	}
	// A break in between starts the watch again.
	history = []*snapshot.Snapshot{kept(20*day, "2"), kept(10*day, "0"), kept(5*day, "2")}
	if got, _ := run(map[string][]map[string]string{"ransomware_protection": mode(local, "2")}, history); len(got) != 0 {
		t.Errorf("broken watch: %v", keysOf(got))
	}

	// Set by a policy: said, but no press that would not take.
	got, _ = run(map[string][]map[string]string{"ransomware_protection": append(mode(local, "1"), mode(policy, "0")...)}, nil)
	if f := got["ransomware/winbox/cfa-off"]; len(f.Fixes) != 0 || !strings.Contains(f.Recommendation, "policy of your organization") {
		t.Errorf("policy: %+v", f)
	}

	// On: nothing to say. Another antivirus: not Defender's to judge.
	if got, ch := run(map[string][]map[string]string{"ransomware_protection": mode(local, "1")}, nil); len(got) != 0 || ch.Status != "pass" {
		t.Errorf("on: %v %+v", keysOf(got), ch)
	}
	other := []map[string]string{{"type": "Antivirus", "name": "Malwarebytes", "state": "On"}}
	if got, ch := run(map[string][]map[string]string{"ransomware_protection": nil, "security_products": other}, nil); len(got) != 0 || ch.Status != "skip" {
		t.Errorf("other antivirus: %v %+v", keysOf(got), ch)
	}
}
