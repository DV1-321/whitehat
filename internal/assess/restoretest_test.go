package assess

import (
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/restoretest"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// restoreRows is a restore_test table of a test at the given time: one
// "checked" row for each result of last week's files, and one file left now.
func restoreRows(at string, results ...string) []map[string]string {
	var rows []map[string]string
	for i, res := range results {
		account := []string{"pat", "sam", "lee"}[i]
		rows = append(rows, map[string]string{"kind": "checked", "at": at, "backup": restoretest.FileHistory, "account": account,
			"path": `C:\Users\` + account + `\Contacts\` + restoretest.FileName, "result": res, "detail": "the test says " + res,
			"planted": "2026-11-22T09:30:00Z", "checked": at})
	}
	rows = append(rows, map[string]string{"kind": "left", "at": at, "backup": restoretest.FileHistory, "account": "pat",
		"path": `C:\Users\pat\Contacts\` + restoretest.FileName, "planted": at})
	return rows
}

func restoreFindings(t *testing.T, change func(s *snapshot.Snapshot)) (map[string]Finding, []Check) {
	t.Helper()
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	c.Rules.LiveDrill = "weekly"
	snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	if err != nil {
		t.Fatal(err)
	}
	change(snaps["winbox"])
	res := Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now})
	out := map[string]Finding{}
	for _, f := range res.Findings {
		if strings.HasPrefix(f.Key, "backup/winbox/restore") {
			out[f.Key] = f
		}
	}
	var checks []Check
	for _, ch := range res.Checks {
		if ch.Host == "winbox" && ch.Name == "restore test" {
			checks = append(checks, ch)
		}
	}
	return out, checks
}

func TestRestoreTest(t *testing.T) {
	const at = "2026-11-29T09:30:00Z"
	const key = "backup/winbox/restore-failed"

	// Found: no finding, a passed check that names the backup.
	got, checks := restoreFindings(t, func(s *snapshot.Snapshot) {
		setRows(s, restoretest.Table, restoreRows(at, restoretest.Found))
	})
	if len(got) != 0 || len(checks) != 1 || checks[0].Status != "pass" || !strings.Contains(checks[0].Note, "File History of pat") {
		t.Fatalf("found: %v %+v", keysOf(got), checks)
	}

	// One account's copy missing: one finding, with the press that opens the
	// backup settings, which is only part of the way.
	got, checks = restoreFindings(t, func(s *snapshot.Snapshot) {
		setRows(s, restoretest.Table, restoreRows(at, restoretest.Found, restoretest.Missing))
	})
	f, ok := got[key]
	if !ok || len(got) != 1 {
		t.Fatalf("missing: %v", keysOf(got))
	}
	if f.Severity != "medium" || f.Category != "backup" || len(f.Fixes) != 1 || f.Fixes[0] != (Fix{"open-settings", "backup"}) || !f.FixesPartial {
		t.Errorf("missing: %+v", f)
	}
	if !strings.Contains(f.Detail, "File History of sam: the test says missing") || strings.Contains(f.Detail, "of pat") {
		t.Errorf("missing detail: %q", f.Detail)
	}
	if len(checks) != 1 || checks[0].Status != "fail" {
		t.Errorf("missing checks: %+v", checks)
	}

	// Waiting or skipped: no finding, the check says why.
	got, checks = restoreFindings(t, func(s *snapshot.Snapshot) {
		setRows(s, restoretest.Table, restoreRows(at, restoretest.Waiting, restoretest.Skip))
	})
	if len(got) != 0 || len(checks) != 1 || checks[0].Status != "skip" || !strings.Contains(checks[0].Note, "the test says waiting") {
		t.Errorf("waiting: %v %+v", keysOf(got), checks)
	}

	// A test too old says nothing about now, even one that found a copy
	// missing.
	const old = "2026-11-01T09:30:00Z"
	got, checks = restoreFindings(t, func(s *snapshot.Snapshot) {
		setRows(s, restoretest.Table, restoreRows(old, restoretest.Missing))
	})
	if len(got) != 0 || len(checks) != 1 || checks[0].Status != "skip" || !strings.Contains(checks[0].Note, "too long ago") {
		t.Errorf("old: %v %+v", keysOf(got), checks)
	}

	// A computer with no backup to test.
	_, checks = restoreFindings(t, func(s *snapshot.Snapshot) {
		setRows(s, restoretest.Table, []map[string]string{{"kind": "none", "at": at}})
	})
	if len(checks) != 1 || checks[0].Status != "skip" || !strings.Contains(checks[0].Note, "no backup on winbox that whitehat can read back") {
		t.Errorf("none: %+v", checks)
	}

	// A host that sends no table is not judged.
	if got, checks = restoreFindings(t, func(*snapshot.Snapshot) {}); len(got) != 0 || len(checks) != 0 {
		t.Errorf("no table: %v %+v", keysOf(got), checks)
	}
}
