package assess

import (
	"strings"
	"testing"

	"whitehat/internal/alarmtest"
	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// mbOn is what Windows Security lists where Malwarebytes took over from
// Microsoft Defender.
var mbOn = []map[string]string{
	{"type": "Firewall", "name": "Windows Firewall", "state": "On", "signatures_up_to_date": "1"},
	{"type": "Antivirus", "name": "Malwarebytes", "state": "On", "signatures_up_to_date": "1"},
	{"type": "Antivirus", "name": "Microsoft Defender Antivirus", "state": "Off", "signatures_up_to_date": "1"},
}

func TestAntivirusInUseWindows(t *testing.T) {
	res := tablesRun(t, "winbox", map[string][]map[string]string{"security_products": mbOn})
	_, ch := findingsAndCheck(res, "winbox", "none/", "antivirus")
	if ch.Status != "pass" ||
		!strings.Contains(ch.Note, "Malwarebytes: on, signatures up to date") ||
		!strings.Contains(ch.Note, "Microsoft Defender Antivirus: off (Windows switches it off while Malwarebytes is on)") ||
		!strings.Contains(ch.Note, "The weekly alarm test leaves no test file here, because Malwarebytes, the antivirus that is on here, does not report") {
		t.Errorf("Malwarebytes on: %+v", ch)
	}

	// Nothing on: a failed check; the finding is the Security Center's.
	res = tablesRun(t, "winbox", map[string][]map[string]string{"security_products": {
		{"type": "Antivirus", "name": "Microsoft Defender Antivirus", "state": "Off", "signatures_up_to_date": "1"},
	}})
	if _, ch = findingsAndCheck(res, "winbox", "none/", "antivirus"); ch.Status != "fail" {
		t.Errorf("none on: %+v", ch)
	}
}

func TestAntivirusInUseMacAndLinux(t *testing.T) {
	r := &run{res: &Result{}}
	v := &HostView{}
	mac := &snapshot.Snapshot{Host: "mac", Platform: "darwin", Tables: map[string]snapshot.Table{"apps": {Rows: []map[string]string{
		{"name": "Malwarebytes.app", "bundle_identifier": "com.malwarebytes.mbam.frontend.application"},
		{"name": "Safari.app", "bundle_identifier": "com.apple.Safari"},
	}}}}
	r.antivirusInUse(charter.Host{Name: "mac"}, mac, v)
	if len(r.res.Checks) != 1 || !strings.Contains(r.res.Checks[0].Note, "XProtect") || !strings.HasSuffix(r.res.Checks[0].Note, "antivirus installed: Malwarebytes") || len(v.Antivirus) != 1 {
		t.Errorf("mac: %+v %v", r.res.Checks, v.Antivirus)
	}

	res := tablesRun(t, "pvebox", map[string][]map[string]string{"deb_packages": {
		{"name": "clamav-daemon", "version": "1.4.3"}, {"name": "clamav-doc", "version": "1.4.3"}, {"name": "openssh-server", "version": "1"},
	}})
	if _, ch := findingsAndCheck(res, "pvebox", "none/", "antivirus"); ch.Status != "pass" || ch.Note != "antivirus installed: ClamAV (package clamav-daemon)" {
		t.Errorf("linux: %+v", ch)
	}
}

func TestAlarmTestOtherAntivirus(t *testing.T) {
	const at = "2026-11-29T09:30:00Z"
	failed := map[string]string{alarmtest.Antivirus: alarmtest.Failed, alarmtest.Watch: alarmtest.Passed, alarmtest.Phone: alarmtest.Passed}

	// A test made before whitehat knew Malwarebytes leaves the test file
	// alone: no finding, and the check says why.
	got, checks := alarmFindings(t, true, func(s *snapshot.Snapshot) {
		setRows(s, alarmtest.Table, alarmRows(at, failed, []string{at}))
		setRows(s, "security_products", mbOn)
	})
	if _, ok := got["alarmtest/winbox/antivirus"]; ok || len(checks) != 1 || checks[0].Status != "pass" || !strings.Contains(checks[0].Note, "Malwarebytes, the antivirus that is on here, does not report") {
		t.Errorf("Malwarebytes: %v %+v", got, checks)
	}

	// Another antivirus that should have caught it: named, with its own
	// advice and no Defender button.
	got, _ = alarmFindings(t, true, func(s *snapshot.Snapshot) {
		setRows(s, alarmtest.Table, alarmRows(at, failed, []string{at}))
		setRows(s, "security_products", []map[string]string{
			{"type": "Antivirus", "name": "Norton 360", "state": "On", "signatures_up_to_date": "1"},
			{"type": "Antivirus", "name": "Microsoft Defender Antivirus", "state": "Off", "signatures_up_to_date": "1"},
		})
	})
	f, ok := got["alarmtest/winbox/antivirus"]
	if !ok || f.Title != "Norton 360 on winbox did not catch whitehat's test file" || len(f.Fixes) != 0 || !strings.Contains(f.Recommendation, "Auto-Protect") {
		t.Errorf("Norton: %+v", f)
	}

	// Defender is the antivirus: Defender's advice and its button.
	got, _ = alarmFindings(t, true, func(s *snapshot.Snapshot) {
		setRows(s, alarmtest.Table, alarmRows(at, failed, []string{at}))
		setRows(s, "security_products", []map[string]string{{"type": "Antivirus", "name": "Microsoft Defender Antivirus", "state": "On", "signatures_up_to_date": "1"}})
	})
	if f, ok = got["alarmtest/winbox/antivirus"]; !ok || len(f.Fixes) != 1 || f.Fixes[0] != (Fix{"control", "defender-realtime"}) {
		t.Errorf("Defender: %+v", f)
	}
}

func TestSecurityCenterOtherAntivirus(t *testing.T) {
	poor := []map[string]string{{"firewall": "Good", "autoupdate": "Good", "antivirus": "Poor", "antispyware": "Good", "internet_settings": "Good", "windows_security_center_service": "Good", "user_account_control": "Good"}}
	res := tablesRun(t, "winbox", map[string][]map[string]string{"security_center": poor, "security_products": {
		{"type": "Antivirus", "name": "Malwarebytes", "state": "Off", "signatures_up_to_date": "1"},
		{"type": "Antivirus", "name": "Microsoft Defender Antivirus", "state": "Off", "signatures_up_to_date": "1"},
	}})
	got, _ := findingsAndCheck(res, "winbox", "windows/", "security center")
	f, ok := got["windows/winbox/security-center"]
	if !ok || len(f.Fixes) != 0 || !strings.HasPrefix(f.Recommendation, "On winbox, open Malwarebytes and check that every switch under Real-Time Protection is on.") {
		t.Errorf("Malwarebytes off: %+v", f)
	}
}
