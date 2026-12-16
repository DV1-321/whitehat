package trim

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/isolate"
)

var now = time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)

func write(t *testing.T, env, rel, content string) {
	t.Helper()
	p := filepath.Join(env, rel)
	os.MkdirAll(filepath.Dir(p), 0o750)
	if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
}

func exists(env, rel string) bool {
	_, err := os.Stat(filepath.Join(env, rel))
	return err == nil
}

// fill makes an environment with files 200 days old, 10 days old and files the
// trimmer must not recognise.
func fill(t *testing.T) string {
	env := t.TempDir()
	for _, rel := range []string{
		"CHARTER.md",
		"remediation-log.jsonl",
		"reports/initial-assessment.md",
		"reports/dashboard.html",
		"reports/notes-2026-01-01.md",
		"reports/2026-11-13T0700Z-report.md", // 200 days old
		"reports/2026-11-13T0700Z-report.pdf",
		"reports/2026-11-13T0700Z-findings.json",
		"reports/2026-11-13-daily.md",
		"reports/2027-05-22T0700Z-report.md", // 10 days old
		"reports/2027-05-22T0700Z-findings.json",
		"reports/2027-05-23T0700Z-findings.json",
		"reports/2027-05-22-daily.md",
		"reports/2027-05-23-daily.md",
		"inventory/desk1-20261113T070000Z.json",
		"inventory/desk1-20270522T070000Z.json",
		"inventory/desk1-20270523T070000Z.json",
		"inventory/nuc1-20261101T070000Z.json", // old, but one of nuc1's newest two
		"inventory/nuc1-20261113T070000Z.json",
		"inventory/hand-made.json",
	} {
		write(t, env, rel, "x")
	}
	return env
}

// The records of a model's investigations are dated logs like the rest.
func TestInvestigations(t *testing.T) {
	env := t.TempDir()
	for _, rel := range []string{
		"investigations/2026-11-13T0700Z-00000000000000aa.json", // 200 days old
		"investigations/2026-11-14T0700Z-00000000000000ab.json",
		"investigations/2027-05-22T0700Z-00000000000000ac.json",
		"investigations/2027-05-23T0700Z-00000000000000ad.json",
		"investigations/notes.json",
		"proposals/00000000000000aa.json",
		"briefings/2026-11-13T0700Z-00000000000000aa.json", // old, but one of the newest two
	} {
		write(t, env, rel, "x")
	}
	res := Run(Options{Env: env, Days: 30, Now: now})
	if len(res.Removed) != 2 || len(res.Problems) != 0 {
		t.Fatalf("removed %v, problems %v", res.Removed, res.Problems)
	}
	for _, kept := range []string{"investigations/2027-05-22T0700Z-00000000000000ac.json", "investigations/2027-05-23T0700Z-00000000000000ad.json", "investigations/notes.json", "proposals/00000000000000aa.json"} {
		if !exists(env, kept) {
			t.Errorf("%s should have been kept", kept)
		}
	}
}

func TestRemovesOnlyOldRecognisedFiles(t *testing.T) {
	env := fill(t)
	write(t, env, "watch-alerts.jsonl",
		`{"at":"2026-11-13T07:00:00Z","host":"desk1","level":1,"action":"warning logged"}`+"\n"+
			`not json`+"\n"+
			`{"at":"2027-05-22T07:00:00Z","host":"desk1","level":1,"action":"warning logged"}`+"\n")

	dry := Run(Options{Env: env, Days: 90, Now: now, DryRun: true})
	if len(dry.Removed) != 5 || dry.AlertLines != 1 {
		t.Fatalf("dry run: %v, %d alert lines", dry.Removed, dry.AlertLines)
	}
	if !exists(env, "reports/2026-11-13T0700Z-report.md") {
		t.Fatal("a dry run removed a file")
	}

	res := Run(Options{Env: env, Days: 90, Now: now})
	if len(res.Problems) > 0 {
		t.Fatal(res.Problems)
	}
	for _, gone := range []string{
		"reports/2026-11-13T0700Z-report.md", "reports/2026-11-13T0700Z-report.pdf",
		"reports/2026-11-13T0700Z-findings.json", "reports/2026-11-13-daily.md",
		"inventory/desk1-20261113T070000Z.json",
	} {
		if exists(env, gone) {
			t.Errorf("%s should have been removed", gone)
		}
	}
	for _, kept := range []string{
		"CHARTER.md", "remediation-log.jsonl", "reports/initial-assessment.md", "reports/dashboard.html",
		"reports/notes-2026-01-01.md", "reports/2027-05-22T0700Z-report.md", "reports/2027-05-22-daily.md",
		"inventory/desk1-20270522T070000Z.json", "inventory/desk1-20270523T070000Z.json",
		"inventory/nuc1-20261101T070000Z.json", "inventory/nuc1-20261113T070000Z.json", "inventory/hand-made.json",
	} {
		if !exists(env, kept) {
			t.Errorf("%s should have been kept", kept)
		}
	}
	b, _ := os.ReadFile(filepath.Join(env, "watch-alerts.jsonl"))
	if got := string(b); strings.Contains(got, "2026-11-13") || !strings.Contains(got, "not json") || !strings.Contains(got, "2027-05-22") {
		t.Fatalf("alerts file after trimming:\n%s", got)
	}
}

func TestIncidentHoldsNearbyFiles(t *testing.T) {
	env := fill(t)
	// A likely attack on 2026-11-20: the files of 2026-11-13 are within 30 days before it.
	write(t, env, "watch-alerts.jsonl",
		`{"at":"2026-11-13T07:00:00Z","host":"desk1","level":1,"action":"warning logged"}`+"\n"+
			`{"at":"2026-11-20T03:00:00Z","host":"desk1","level":2,"action":"alert only"}`+"\n")
	write(t, env, "reports/2026-06-01T0700Z-report.md", "x") // a year old, far from the incident

	res := Run(Options{Env: env, Days: 90, Now: now})
	if len(res.Incidents) != 1 || res.Held != 5 || res.AlertLines != 0 {
		t.Fatalf("incidents %d, held %d, alert lines %d, removed %v", len(res.Incidents), res.Held, res.AlertLines, res.Removed)
	}
	if !exists(env, "reports/2026-11-13T0700Z-findings.json") || !exists(env, "inventory/desk1-20261113T070000Z.json") {
		t.Fatal("evidence near the incident was removed")
	}
	if exists(env, "reports/2026-06-01T0700Z-report.md") {
		t.Fatal("a file far from the incident should still be trimmed")
	}
	b, _ := os.ReadFile(filepath.Join(env, "watch-alerts.jsonl"))
	if strings.Count(string(b), "\n") != 2 {
		t.Fatalf("alerts near the incident were dropped:\n%s", b)
	}
}

func TestNothingRemovedWhileIsolated(t *testing.T) {
	env := fill(t)
	defer isolate.KeepIn(env)()
	write(t, env, "isolation.json", `{"active":true,"at":"2027-05-30T00:00:00Z"}`)
	res := Run(Options{Env: env, Days: 90, Now: now})
	if res.Suspended == "" || len(res.Removed) != 0 || !exists(env, "reports/2026-11-13T0700Z-report.md") {
		t.Fatalf("trimmed during an open incident: %+v", res)
	}

	// A past isolation is an incident with its own hold window.
	write(t, env, "isolation.json", `{"active":false,"at":"2026-11-14T00:00:00Z","reconnected_at":"2026-11-15T00:00:00Z"}`)
	res = Run(Options{Env: env, Days: 90, Now: now})
	if res.Suspended != "" || len(res.Removed) != 0 || res.Held != 5 {
		t.Fatalf("after reconnecting: %+v", res)
	}
}
