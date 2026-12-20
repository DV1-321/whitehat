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

	// ClamAV and its daemon are one antivirus; a removed package that kept its
	// settings (dpkg's rc) is not there.
	res = tablesRun(t, "pvebox", map[string][]map[string]string{"deb_packages": {
		{"name": "clamav", "version": "1.4.3", "status": "install ok installed"}, {"name": "clamav-daemon", "version": "1.4.3", "status": "install ok installed"},
		{"name": "mdatp", "version": "101", "status": "deinstall ok config-files"},
	}})
	if _, ch := findingsAndCheck(res, "pvebox", "none/", "antivirus"); ch.Status != "pass" || ch.Note != "antivirus installed: ClamAV (packages clamav, clamav-daemon)" {
		t.Errorf("linux, one line per product: %+v", ch)
	}
	res = tablesRun(t, "pvebox", map[string][]map[string]string{"deb_packages": {
		{"name": "clamav", "version": "1.4.3", "status": "deinstall ok config-files"}, {"name": "openssh-server", "version": "1", "status": "install ok installed"},
	}})
	if _, ch := findingsAndCheck(res, "pvebox", "none/", "antivirus"); ch.Status != "skip" {
		t.Errorf("linux, removed: %+v", ch)
	}
}

func TestDebInstalled(t *testing.T) {
	for status, want := range map[string]bool{"": true, "install ok installed": true, "hold ok installed": true,
		"deinstall ok config-files": false, "install ok half-installed": false, "install ok unpacked": false, "installed": false} {
		if got := debInstalled(status); got != want {
			t.Errorf("%q: %v", status, got)
		}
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

func TestAntivirusTallies(t *testing.T) {
	row := func(channel, source, id, n, first, last string) map[string]string {
		return map[string]string{"channel": channel, "source": source, "eventid": id, "n": n, "first": first, "last": last}
	}
	got := AntivirusTallies([]map[string]string{
		row("Application", "Kaspersky Endpoint Security", "302", "2", "2026-11-20T08:00:00Z", "2026-11-21T09:00:00Z"),
		row("Application", "Kaspersky Endpoint Security", "312", "1", "2026-11-21T09:00:00Z", "2026-11-21T09:00:00Z"),
		row("Kaspersky Event Log", "KES", "302", "3", "2026-11-19T08:00:00Z", "2026-11-22T09:00:00Z"),
		row("Kaspersky Event Log", "KES", "307", "2", "2026-11-19T08:00:00Z", "2026-11-22T09:00:00Z"),
		row("Kaspersky Event Log", "KES", "214", "1", "2026-11-25T08:00:00Z", "2026-11-25T08:00:00Z"),
		row("Application", "Sophos", "42", "1", "2026-11-23T08:00:00Z", "2026-11-23T08:00:00Z"),
		row("Application", "Sophos Anti-Virus", "32", "2", "2026-11-21T08:00:00Z", "2026-11-22T08:00:00Z"),
		row("Application", "SecurityCenter", "15", "9", "2026-11-23T08:00:00Z", "2026-11-23T08:00:00Z"),
	})
	// Of Kaspersky's two logs, which hold the same events, the busier is
	// taken, not the sum. Sophos' two parts each log their own, so they add up.
	want := []AntivirusTally{
		{Found: 3, Removed: 2, Off: 1, First: "2026-11-19", Last: "2026-11-22", OffLast: "2026-11-25"},
		{Found: 3, First: "2026-11-21", Last: "2026-11-23"},
	}
	if len(got) != 2 || got[0].Product.Name != "Kaspersky" || got[1].Product.Name != "Sophos" {
		t.Fatalf("products: %+v", got)
	}
	for i := range want {
		want[i].Product = got[i].Product
		if got[i].Found != want[i].Found || got[i].Removed != want[i].Removed || got[i].Failed != want[i].Failed || got[i].Off != want[i].Off ||
			got[i].First != want[i].First || got[i].Last != want[i].Last || got[i].OffLast != want[i].OffLast {
			t.Errorf("%s: got %+v, want %+v", got[i].Product.Name, got[i], want[i])
		}
	}
}

func TestOtherAntivirusEvents(t *testing.T) {
	run := func(extra map[string][]map[string]string) (map[string]Finding, Check) {
		t.Helper()
		tables := map[string][]map[string]string{"events_system": nil, "events_defender": nil, "events_security": nil, "events_application": nil, "new_services": nil, "events_antivirus": nil}
		for k, v := range extra {
			tables[k] = v
		}
		return findingsAndCheck(tablesRun(t, "winbox", tables), "winbox", "events/", "logs and scan records")
	}
	product := func(name, state string) []map[string]string {
		return []map[string]string{{"type": "Antivirus", "name": name, "state": state, "signatures_up_to_date": "1"}}
	}
	kas := func(channel, id, n string) map[string]string {
		return map[string]string{"channel": channel, "source": "Kaspersky Endpoint Security", "eventid": id, "n": n, "first": "2026-11-20T08:00:00Z", "last": "2026-11-29T09:00:00Z"}
	}

	// Kaspersky found two things and could not remove one.
	got, ch := run(map[string][]map[string]string{"security_products": product("Kaspersky Endpoint Security for Windows", "On"),
		"events_antivirus": {kas("Application", "302", "2"), kas("Application", "312", "1")}})
	f, ok := got["events/winbox/malware-kaspersky"]
	if !ok || f.Title != "Kaspersky found malware on winbox (2 detections in 30 days)" || !strings.Contains(f.Detail, "1 item it could not clean or remove") ||
		!strings.Contains(f.Recommendation, "possibly infected") || f.Facts["failed_actions"] != "1" || ch.Status != "fail" {
		t.Errorf("Kaspersky: %+v %+v", f, ch)
	}
	if f.Severity != "high" && f.Severity != "critical" {
		t.Errorf("a failed removal is high: %s", f.Severity)
	}

	// Kaspersky could not remove something, and its record of finding it is
	// older than the 30 days: still high, the threat may be there.
	got, ch = run(map[string][]map[string]string{"security_products": product("Kaspersky Endpoint Security for Windows", "On"),
		"events_antivirus": {kas("Application", "313", "1")}})
	f, ok = got["events/winbox/malware-kaspersky"]
	if !ok || f.Title != "Kaspersky could not remove malware on winbox (1 item in 30 days)" || !strings.Contains(f.Detail, "between 2026-11-20 and 2026-11-29") ||
		!strings.Contains(f.Recommendation, "possibly infected") || (f.Severity != "high" && f.Severity != "critical") || ch.Status != "fail" {
		t.Errorf("Kaspersky failed alone: %+v %+v", f, ch)
	}

	// Defender the same: a failed action alone is raised.
	got, _ = run(map[string][]map[string]string{"events_defender": {{"eventid": "1118", "n": "2", "first": "2026-11-25T08:00:00Z", "last": "2026-11-26T08:00:00Z"}}})
	f, ok = got["events/winbox/malware"]
	if !ok || f.Title != "Microsoft Defender could not remove malware on winbox (2 failed actions in 30 days)" || !strings.Contains(f.Detail, "between 2026-11-25 and 2026-11-26") ||
		(f.Severity != "high" && f.Severity != "critical") {
		t.Errorf("Defender failed alone: %+v", f)
	}

	// Kaspersky on and nothing in its log: said so.
	got, ch = run(map[string][]map[string]string{"security_products": product("Kaspersky Endpoint Security for Windows", "On")})
	if len(got) != 0 || ch.Status != "pass" || !strings.Contains(ch.Note, "no Kaspersky detections in its event log in 30 days") {
		t.Errorf("quiet Kaspersky: %v %+v", got, ch)
	}

	// Sophos' one detection fell on the day the alarm test left its file.
	const at = "2026-11-29T09:30:00Z"
	got, ch = run(map[string][]map[string]string{"security_products": product("Sophos Intercept X", "On"),
		alarmtest.Table:    alarmRows(at, map[string]string{alarmtest.Antivirus: alarmtest.Passed}, []string{at}),
		"events_antivirus": {{"channel": "Application", "source": "Sophos", "eventid": "42", "n": "1", "first": "2026-11-29T09:31:00Z", "last": "2026-11-29T09:31:00Z"}}})
	if _, ok := got["events/winbox/malware-sophos"]; ok || !strings.Contains(ch.Note, "1 Sophos detection on the days whitehat's alarm test left its test file") {
		t.Errorf("alarm test: %v %+v", got, ch)
	}

	// Protection turned off, and no antivirus is on now: raised, with
	// Kaspersky's own switch. With one on, only noted.
	off := map[string][]map[string]string{"security_products": product("Kaspersky Endpoint Security for Windows", "Off"),
		"events_antivirus": {kas("Kaspersky Event Log", "214", "2")}}
	got, _ = run(off)
	if f, ok := got["events/winbox/protection-off-kaspersky"]; !ok || !strings.Contains(f.Recommendation, "File Threat Protection") {
		t.Errorf("off: %v", got)
	}
	off["security_products"] = product("Kaspersky Endpoint Security for Windows", "On")
	got, ch = run(off)
	if len(got) != 0 || !strings.Contains(ch.Note, "Kaspersky protection turned off 2 times, most recently on 2026-11-29 (an antivirus is on now)") {
		t.Errorf("off, on again: %v %+v", got, ch)
	}
}
