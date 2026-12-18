package assess

import (
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/alarmtest"
	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// alarmRows is an alarm_test table: the record of a test at the given time,
// its parts, the times it left its file and the accounts it left.
func alarmRows(at string, parts map[string]string, dropped []string, left ...string) []map[string]string {
	var rows []map[string]string
	for _, name := range []string{alarmtest.Antivirus, alarmtest.Watch, alarmtest.Phone} {
		if res, ok := parts[name]; ok {
			rows = append(rows, map[string]string{"kind": "part", "at": at, "name": name, "result": res, "why": "the test says why"})
		}
	}
	for _, d := range dropped {
		rows = append(rows, map[string]string{"kind": "dropped", "at": d})
	}
	for _, a := range left {
		rows = append(rows, map[string]string{"kind": "left", "at": at, "account": a})
	}
	return rows
}

func alarmFindings(t *testing.T, weekly bool, change func(s *snapshot.Snapshot)) (map[string]Finding, []Check) {
	t.Helper()
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	if weekly {
		c.Rules.LiveDrill = "weekly"
	}
	snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	if err != nil {
		t.Fatal(err)
	}
	change(snaps["winbox"])
	res := Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now})
	out := map[string]Finding{}
	for _, f := range res.Findings {
		if f.Category == "alarm-test" || f.Category == "events" {
			out[f.Key] = f
		}
	}
	var checks []Check
	for _, ch := range res.Checks {
		if ch.Host == "winbox" && ch.Name == "alarm test" {
			checks = append(checks, ch)
		}
	}
	return out, checks
}

func TestAlarmTestFindings(t *testing.T) {
	const at = "2026-11-29T09:30:00Z"
	all := func(res string) map[string]string {
		return map[string]string{alarmtest.Antivirus: res, alarmtest.Watch: res, alarmtest.Phone: res}
	}

	// A test that passed: no finding, a passed check.
	got, checks := alarmFindings(t, true, func(s *snapshot.Snapshot) {
		setRows(s, alarmtest.Table, alarmRows(at, all(alarmtest.Passed), []string{at}))
	})
	if len(got) != 0 || len(checks) != 1 || checks[0].Status != "pass" {
		t.Fatalf("passed: %v %+v", got, checks)
	}

	// Every part failed and an account was left.
	got, checks = alarmFindings(t, true, func(s *snapshot.Snapshot) {
		setRows(s, alarmtest.Table, alarmRows(at, all(alarmtest.Failed), []string{at}, "wh-test-0a1b2c"))
	})
	for _, k := range []string{"alarmtest/winbox/antivirus", "alarmtest/winbox/watch", "alarmtest/winbox/phone", "alarmtest/winbox/account-left/wh-test-0a1b2c"} {
		if _, ok := got[k]; !ok {
			t.Errorf("missing %s; have %v", k, keysOf(got))
		}
	}
	if f := got["alarmtest/winbox/antivirus"]; len(f.Fixes) != 1 || f.Fixes[0] != (Fix{"control", "defender-realtime"}) || f.Severity != "high" {
		t.Errorf("antivirus: %+v", f)
	}
	if f := got["alarmtest/winbox/account-left/wh-test-0a1b2c"]; !strings.Contains(f.Recommendation, "Remove-LocalUser -Name wh-test-0a1b2c") {
		t.Errorf("account left: %q", f.Recommendation)
	}
	if len(checks) != 1 || checks[0].Status != "fail" {
		t.Errorf("checks: %+v", checks)
	}

	// Phone messages not switched on: a low finding; another part that
	// could not be tried is only a note.
	got, _ = alarmFindings(t, true, func(s *snapshot.Snapshot) {
		setRows(s, alarmtest.Table, alarmRows(at, map[string]string{alarmtest.Antivirus: alarmtest.Untried, alarmtest.Watch: alarmtest.Passed, alarmtest.Phone: alarmtest.Untried}, nil))
	})
	if f, ok := got["alarmtest/winbox/phone-off"]; !ok || f.Severity != "low" || len(got) != 1 {
		t.Errorf("phone off: %v", keysOf(got))
	}

	// An old test says nothing about now; with live_drill weekly it is a
	// finding of its own, without it nothing.
	const old = "2026-11-01T09:30:00Z"
	got, _ = alarmFindings(t, true, func(s *snapshot.Snapshot) {
		setRows(s, alarmtest.Table, alarmRows(old, all(alarmtest.Failed), []string{old}))
	})
	if _, ok := got["alarmtest/winbox/not-run"]; !ok || len(got) != 1 {
		t.Errorf("old test, weekly: %v", keysOf(got))
	}
	if got, _ = alarmFindings(t, false, func(s *snapshot.Snapshot) {
		setRows(s, alarmtest.Table, alarmRows(old, all(alarmtest.Failed), []string{old}))
	}); len(got) != 0 {
		t.Errorf("old test, not asked for: %v", keysOf(got))
	}

	// A host that sends no table is not judged.
	if got, checks = alarmFindings(t, true, func(*snapshot.Snapshot) {}); len(got) != 0 || len(checks) != 0 {
		t.Errorf("no table: %v %+v", got, checks)
	}
}

// Defender reports the test file, rightly. Those detections are not malware
// found on the computer, and nothing else is hidden by them.
func TestDefenderSeesTheAlarmTest(t *testing.T) {
	// ev() puts the detections between 2026-11-20 and 2026-11-29.
	drops := []string{"2026-11-20T07:59:00Z", "2026-11-29T08:59:00Z"}
	quiet := func(s *snapshot.Snapshot) {
		for _, tb := range []string{"events_system", "events_security", "events_application", "new_services", "malwarebytes_records"} {
			setRows(s, tb, nil)
		}
	}
	cases := []struct {
		name    string
		events  []map[string]string
		dropped []string
		malware bool
	}{
		{"two tests, two detections", []map[string]string{ev("1116", 2), ev("1117", 2)}, drops, false},
		{"one file logged twice each time", []map[string]string{ev("1116", 4), ev("1117", 2)}, drops, false},
		{"more than the tests explain", []map[string]string{ev("1116", 5), ev("1117", 5)}, drops, true},
		{"an action failed", []map[string]string{ev("1116", 2), ev("1117", 1), ev("1118", 1)}, drops, true},
		{"the first detection was on another day", []map[string]string{ev("1116", 2), ev("1117", 2)}, drops[1:], true},
		{"no test recorded", []map[string]string{ev("1116", 1), ev("1117", 1)}, nil, true},
	}
	for _, c := range cases {
		got := eventFindings(t, func(s *snapshot.Snapshot) {
			quiet(s)
			setRows(s, "events_defender", c.events)
			parts := map[string]string{alarmtest.Antivirus: alarmtest.Passed}
			if c.dropped != nil {
				setRows(s, alarmtest.Table, alarmRows("2026-11-29T09:30:00Z", parts, c.dropped))
			}
		})
		if _, ok := got["events/winbox/malware"]; ok != c.malware {
			t.Errorf("%s: malware finding %v, want %v", c.name, ok, c.malware)
		}
	}
}

func keysOf(m map[string]Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
