package assess

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

func eventFindings(t *testing.T, change func(s *snapshot.Snapshot)) map[string]Finding {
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
	change(snaps["winbox"])
	out := map[string]Finding{}
	for _, f := range Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now}).Findings {
		if f.Category == "events" {
			out[f.Key] = f
		}
	}
	return out
}

func ev(id string, n int) map[string]string {
	return map[string]string{"eventid": id, "n": strconv.Itoa(n), "first": "2026-11-20T08:00:00Z", "last": "2026-11-29T09:00:00Z"}
}

func TestWindowsEvents(t *testing.T) {
	if got := eventFindings(t, func(*snapshot.Snapshot) {}); len(got) != 0 {
		t.Fatalf("a snapshot without event tables must not be judged: %v", got)
	}
	quiet := func(s *snapshot.Snapshot) {
		for _, tb := range []string{"events_system", "events_defender", "events_security", "events_application", "new_services", "malwarebytes_records"} {
			setRows(s, tb, nil)
		}
	}
	if got := eventFindings(t, quiet); len(got) != 0 {
		t.Fatalf("a quiet host was reported: %v", got)
	}
	recent := strconv.FormatInt(Now.AddDate(0, 0, -5).Unix(), 10)
	old := strconv.FormatInt(Now.AddDate(0, 0, -90).Unix(), 10)
	got := eventFindings(t, func(s *snapshot.Snapshot) {
		quiet(s)
		setRows(s, "events_defender", []map[string]string{ev("1116", 2), ev("1117", 2), ev("5001", 1)})
		setRows(s, "events_security", []map[string]string{ev("1102", 1), ev("4625", 49)})
		setRows(s, "new_services", []map[string]string{
			{"data": `{"EventData":{"ServiceName":"Good","ImagePath":"C:\\Program Files\\Good\\good.exe"}}`, "last": "2026-11-29T09:00:00Z"},
			{"data": `{"EventData":{"ServiceName":"Odd","ImagePath":"C:\\Users\\x\\AppData\\Local\\Temp\\odd.exe"}}`, "last": "2026-11-29T09:00:00Z"},
			// Set up by an installer and taken away again: said, as a small
			// finding with nothing to disable.
			{"data": `{"EventData":{"ServiceName":"Helper Installer","ImagePath":"C:\\Users\\x\\AppData\\Local\\Temp\\setup-helper.exe"}}`, "last": "2026-11-29T09:00:00Z"},
			// The program is under Program Files; only its log is not.
			{"data": `{"EventData":{"ServiceName":"Logger","ImagePath":"\"C:\\Program Files\\App\\svc.exe\" --log C:\\Windows\\Temp\\x.log"}}`, "last": "2026-11-29T09:00:00Z"},
			{"data": `not json`},
		})
		setRows(s, "services", append(append([]map[string]string{}, s.Rows("services")...), map[string]string{"name": "Odd", "start_type": "AUTO_START"}))
		setRows(s, "malwarebytes_records", []map[string]string{
			{"path": `C:\ProgramData\Malwarebytes\MBAMService\RtpDetections\a.json`, "mtime": recent},
			{"path": `C:\ProgramData\Malwarebytes\MBAMService\RtpDetections\b.json`, "mtime": old},
			{"path": `C:\ProgramData\Malwarebytes\MBAMService\MwacDetections\c.json`, "mtime": recent},
			{"path": `C:\ProgramData\Malwarebytes\MBAMService\ScanResults\d.json`, "mtime": recent},
		})
	})
	if f := got["events/winbox/service-path"]; len(f.Fixes) != 1 || f.Fixes[0].Target != "Odd" || strings.Contains(f.Detail, "Logger") || strings.Contains(f.Detail, "Helper Installer") {
		t.Errorf("the service that is there: %+v", f)
	}
	if f := got["events/winbox/service-gone"]; f.Severity != "low" || len(f.Fixes) != 0 || !strings.Contains(f.Detail, "Helper Installer") || strings.Contains(f.Detail, "Odd") {
		t.Errorf("the service that is gone: %+v", f)
	}
	for _, key := range []string{"events/winbox/malware", "events/winbox/protection-off", "events/winbox/log-cleared", "events/winbox/service-path", "events/winbox/malwarebytes"} {
		if _, ok := got[key]; !ok {
			t.Errorf("missing %s; have %v", key, got)
		}
	}
	if _, ok := got["events/winbox/failed-logons"]; ok {
		t.Error("49 failed sign-ins is below the limit")
	}
	if f := got["events/winbox/malwarebytes"]; f.Facts["detections"] != "1" || f.Facts["web_blocks"] != "1" {
		t.Errorf("Malwarebytes counts: %v", f.Facts)
	}
	if d := got["events/winbox/service-path"].Detail; !contains(d, `"Odd"`) || contains(d, "Good") {
		t.Errorf("service list: %s", d)
	}
	// The install event stays for 30 days. Once the service is disabled the
	// finding is not raised again, whatever its name's case.
	got = eventFindings(t, func(s *snapshot.Snapshot) {
		quiet(s)
		setRows(s, "new_services", []map[string]string{
			{"data": `{"EventData":{"ServiceName":"Odd","ImagePath":"C:\\Users\\x\\AppData\\Local\\Temp\\odd.exe"}}`, "last": "2026-11-29T09:00:00Z"},
		})
		setRows(s, "services", []map[string]string{{"name": "odd", "start_type": "DISABLED"}})
	})
	if _, ok := got["events/winbox/service-path"]; ok {
		t.Error("a service that is disabled now was raised again")
	}
	// At the limit, failed sign-ins are reported; another antivirus being on
	// explains Defender turning itself off.
	got = eventFindings(t, func(s *snapshot.Snapshot) {
		quiet(s)
		setRows(s, "events_security", []map[string]string{ev("4625", failedSignInLimit)})
		setRows(s, "events_defender", []map[string]string{ev("5001", 3)})
		setRows(s, "security_products", []map[string]string{{"type": "Antivirus", "name": "Malwarebytes", "state": "On", "signatures_up_to_date": "1"}})
	})
	if _, ok := got["events/winbox/failed-logons"]; !ok || len(got) != 1 {
		t.Errorf("want only failed-logons, have %v", got)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
