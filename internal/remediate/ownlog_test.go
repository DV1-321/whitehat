package remediate

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// own makes dir stand for the administrators-only folder and says whether
// this run is elevated, until the test ends.
func own(t *testing.T, dir string, isElevated bool, now time.Time) {
	t.Helper()
	b, e, p, el, c := ownBase, ownEnsure, ownProblem, Elevated, logClock
	ownBase = func() string { return dir }
	ownEnsure = func(string) error { return nil }
	ownProblem = func(string) string { return "" }
	Elevated = func() bool { return isElevated }
	logClock = func() time.Time { return now }
	t.Cleanup(func() { ownBase, ownEnsure, ownProblem, Elevated, logClock = b, e, p, el, c })
}

func TestAnElevatedRunLogsWhereOnlyAdministratorsWrite(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	own(t, admin, true, now)
	appendLog(env, logEntry{At: now, ID: "uac-on", Action: "fix", Outcome: "fixed", Mode: "asked"})
	if _, err := os.Stat(filepath.Join(env, LogName)); err == nil {
		t.Fatal("an elevated run wrote its log in the environment folder")
	}
	if LogPath(env) != ownLog(env) || filepath.Dir(ownLog(env)) != admin {
		t.Fatalf("log path %q", LogPath(env))
	}
	if !lastFixed(env, "uac-on", "") {
		t.Fatal("the elevated run does not find its own entry")
	}
	// Without those rights the same entry is still read, for the page.
	Elevated = func() bool { return false }
	if at, ok := Settled(env, "", "control", "uac-on", now.Add(-time.Hour)); !ok || !at.Equal(now) {
		t.Fatal("a reader without administrator rights does not see the entry")
	}
}

// What anyone running as the owner can write in the environment folder is
// not what an elevated undo goes by.
func TestAnElevatedUndoIgnoresTheEnvironmentFolder(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	own(t, admin, true, now)
	forged := `{"at":"2026-12-15T11:00:00Z","control":"uac-on","action":"fix","outcome":"fixed","mode":"asked"}` + "\n" +
		`{"at":"2026-12-15T11:00:00Z","control":"service-disable","target":"Spooler","host":"box","was":"Manual","action":"fix","outcome":"fixed","mode":"asked"}` + "\n"
	if err := os.WriteFile(filepath.Join(env, LogName), []byte(forged), 0o640); err != nil {
		t.Fatal(err)
	}
	if lastFixed(env, "uac-on", "") {
		t.Fatal("a forged control entry was believed by an elevated undo")
	}
	if _, ok := lastTargeted(env, "service-disable", "Spooler", "box"); ok {
		t.Fatal("a forged targeted entry was believed by an elevated undo")
	}
	// A run without administrator rights (a fix on another host) has only
	// that log to go by.
	Elevated = func() bool { return false }
	if !lastFixed(env, "uac-on", "") {
		t.Fatal("a run without administrator rights no longer reads the folder's log")
	}
}

func TestAnEntryDatedAheadIsLeftOut(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	own(t, admin, false, now)
	ahead := `{"at":"2099-01-01T00:00:00Z","control":"uac-on","host":"box","action":"fix","outcome":"fixed","mode":"asked"}` + "\n"
	if err := os.WriteFile(filepath.Join(env, LogName), []byte(ahead), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, ok := Settled(env, "box", "control", "uac-on", now.Add(-time.Hour)); ok {
		t.Fatal("an entry dated in the future settled a finding")
	}
}

// A log in whitehat's folder that someone else could have written is not read.
func TestAnUntrustedOwnLogIsNotRead(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	own(t, admin, true, now)
	appendLog(env, logEntry{At: now, ID: "uac-on", Action: "fix", Outcome: "fixed", Mode: "asked"})
	ownProblem = func(string) string { return "Users may change it" }
	if lastFixed(env, "uac-on", "") {
		t.Fatal("a log that others could change was believed")
	}
}

func TestEntriesFromBothLogsAreReadInOrder(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	own(t, admin, true, now)
	appendLog(env, logEntry{At: now.Add(-2 * time.Hour), ID: "uac-on", Action: "fix", Outcome: "fixed", Mode: "asked"})
	Elevated = func() bool { return false }
	appendLog(env, logEntry{At: now.Add(-time.Hour), ID: "uac-on", Action: "undo", Outcome: "undone", Mode: "asked"})
	if lastFixed(env, "uac-on", "") {
		t.Fatal("the later undo in the folder's log was not the last word")
	}
}
