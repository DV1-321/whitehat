package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
)

// A finding whitehat fixed leaves the score and the lists at once, and comes
// back by itself if the next collection still finds the problem.
func TestSettledFindings(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	run := pastRun{Environment: "lab", At: now.Add(-time.Hour), Findings: []assess.Finding{
		{Key: "autostart/h1/temp", Host: "h1", Severity: "high", Title: "Two odd starters",
			Fixes: []assess.Fix{{Kind: "task-disable", Target: `\Odd`}, {Kind: "control", Target: "firewall-on"}}},
		{Key: "other/h1", Host: "h1", Severity: "medium", Title: "Something else"},
	}}
	b, _ := json.Marshal(run)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1100Z-findings.json"), b, 0o640)
	os.WriteFile(filepath.Join(env, "inventory", "h1-20261202T100000Z.json"), []byte("{}"), 0o640)
	logFile := filepath.Join(env, "remediation-log.jsonl")
	Version = "1.2.3"
	defer func() { Version = "" }()
	page := func() string {
		t.Helper()
		out, err := DashboardHTML(env, now, &Live{CanFix: true})
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	open := func(p string) bool {
		return strings.Contains(p, `aria-label="Security score 80 out of 100`) && !strings.Contains(p, "to be confirmed")
	}
	fixed := func(p string) bool {
		return strings.Contains(p, `aria-label="Security score 95 out of 100`) && strings.Contains(p, "Fixed by whitehat, to be confirmed") &&
			strings.Contains(p, "fixed 2026-12-02 11:30 UTC") && !strings.Contains(p, `/run/fix/autostart/h1/temp`)
	}
	const task = `{"at":"2026-12-02T11:30:00Z","control":"task-disable","target":"\\Odd","host":"h1","action":"fix","outcome":"fixed","mode":"asked"}` + "\n"
	const wall = `{"at":"2026-12-02T11:29:00Z","control":"firewall-on","host":"h1","action":"fix","outcome":"already","mode":"asked"}` + "\n"

	if p := page(); !open(p) {
		t.Error("with no log the finding must be open")
	} else if !strings.Contains(p, "whitehat v1.2.3") {
		t.Error("the page does not show the program's version")
	}
	// One of its two fixes done is not enough.
	os.WriteFile(logFile, []byte(task), 0o640)
	if p := page(); !open(p) {
		t.Error("a finding with one of two fixes done was taken off the list")
	}
	os.WriteFile(logFile, []byte(task+wall), 0o640)
	if p := page(); !fixed(p) {
		t.Error("a fully fixed finding still counts, or is not shown as fixed")
	}
	// Everything else that lists open findings says the same.
	if at, ok := Fixed(env, run.Findings)["autostart/h1/temp"]; !ok || !at.Equal(now.Add(-30*time.Minute)) || len(Fixed(env, run.Findings)) != 1 {
		t.Errorf("Fixed = %v", Fixed(env, run.Findings))
	}
	if _, err := WriteDigest(env, "daily", now, false); err != nil {
		t.Fatal(err)
	}
	d, _ := os.ReadFile(filepath.Join(env, "reports", "2026-12-02-daily.md"))
	if dg := string(d); !strings.Contains(dg, "1 finding is open") || !strings.Contains(dg, "## Fixed by whitehat, to be confirmed") ||
		!strings.Contains(dg, "| high | h1 | Two odd starters | 2026-12-02 11:30 UTC |") || strings.Contains(dg, "## What to do first") ||
		!strings.Contains(dg, "Nothing was resolved.") {
		t.Errorf("the digest does not set the fixed finding apart:\n%s", dg)
	}
	if h := History(env, now); len(h.Oldest) != 1 || h.Oldest[0].Title != "Something else" {
		t.Errorf("history lists as open: %+v", h.Oldest)
	}
	res := &assess.Result{Environment: "lab", GeneratedAt: run.At, Findings: run.Findings, Charter: &charter.Charter{}}
	if md := reportMarkdown(res, nil, nil, false, Fixed(env, run.Findings)); !strings.Contains(md, "**Fixed by whitehat 2026-12-02 11:30 UTC.**") ||
		!strings.Contains(md, "Two odd starters (fixed by whitehat, to be confirmed)") || strings.Count(md, "ixed by whitehat") != 2 || !strings.Contains(md, "1 finding counted above whitehat has fixed") {
		t.Errorf("the report does not mark the fixed finding:\n%s", md)
	}
	// Fixes that cover only part of a finding never make it fixed.
	part := run
	part.Findings = append([]assess.Finding(nil), run.Findings...)
	part.Findings[0].FixesPartial = true
	pb, _ := json.Marshal(part)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1100Z-findings.json"), pb, 0o640)
	if p := page(); !open(p) {
		t.Error("a finding fixed in part was taken off the list")
	}
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1100Z-findings.json"), b, 0o640)
	// The same fix on another host says nothing about this one.
	os.WriteFile(logFile, []byte(strings.ReplaceAll(task, `"host":"h1"`, `"host":"h2"`)+wall), 0o640)
	if p := page(); !open(p) {
		t.Error("a fix on another host settled this host's finding")
	}
	// Undone, or failed: open again.
	for _, last := range []string{
		`{"at":"2026-12-02T11:40:00Z","control":"task-disable","target":"\\Odd","host":"h1","action":"undo","outcome":"undone","mode":"asked"}`,
		`{"at":"2026-12-02T11:40:00Z","control":"task-disable","target":"\\Odd","host":"h1","action":"fix","outcome":"failed","mode":"asked"}`,
	} {
		os.WriteFile(logFile, []byte(task+wall+last+"\n"), 0o640)
		if p := page(); !open(p) {
			t.Errorf("after %s the finding must be open", last)
		}
	}
	// A collection after the fix ends it: the assessment now speaks for itself.
	os.WriteFile(logFile, []byte(task+wall), 0o640)
	os.WriteFile(filepath.Join(env, "inventory", "h1-20261202T114500Z.json"), []byte("{}"), 0o640)
	if p := page(); !open(p) {
		t.Error("a fix older than the newest inventory still hides the finding")
	}
	// An inventory with no time in its name counts by when it was written.
	os.Remove(filepath.Join(env, "inventory", "h1-20261202T114500Z.json"))
	if p := page(); !fixed(p) {
		t.Error("with the newer inventory gone the fix must count again")
	}
	plain := filepath.Join(env, "inventory", "h1.json")
	os.WriteFile(plain, []byte("{}"), 0o640)
	os.Chtimes(plain, now.Add(-15*time.Minute), now.Add(-15*time.Minute))
	if p := page(); !open(p) {
		t.Error("a fix older than an inventory named h1.json still hides the finding")
	}
}
