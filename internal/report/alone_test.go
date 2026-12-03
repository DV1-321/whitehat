package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAloneOnThePage(t *testing.T) {
	now := time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC)
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	charter := func(mode string) {
		os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| here | windows | high |\n\n"+
			"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | "+mode+" |\n"), 0o640)
	}
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"),
		[]byte(`{"environment":"lab","generated_at":"2026-12-02T12:00:00Z","findings":[]}`), 0o640)
	page := func() string {
		t.Helper()
		b, err := DashboardHTML(env, now, nil)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// Not allowed and nothing done: the page says nothing about it.
	charter("approve")
	if strings.Contains(page(), "What whitehat did by itself") {
		t.Error("the card is shown although whitehat may not act alone and did not")
	}

	// Allowed, but nothing runs it yet.
	charter("safe")
	p := page()
	for _, want := range []string{"What whitehat did by itself", "No run is recorded yet", "Windows Firewall is on for every network type",
		"User Account Control is on", "It has changed nothing by itself in the last 30 days", `class="card alone quiet-run"`} {
		if !strings.Contains(p, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(p, "SMBv1") || strings.Contains(p, "Guest account") {
		t.Error("the card names a protection whitehat may not touch alone")
	}

	// Two runs: one fixed the firewall and UAC, the next the firewall again.
	log := `{"at":"2026-12-02T10:00:00Z","control":"firewall-on","host":"here","action":"fix","outcome":"fixed","detail":"was: off for <b>Public</b>","mode":"unattended"}
{"at":"2026-12-02T10:00:00Z","control":"uac-on","host":"here","action":"fix","outcome":"fixed","detail":"was: off","mode":"unattended"}
{"at":"2026-12-02T10:30:00Z","control":"smb1-off","host":"here","action":"fix","outcome":"fixed","detail":"asked for","mode":"asked"}
{"at":"2026-12-02T12:00:00Z","control":"firewall-on","host":"here","action":"fix","outcome":"fixed","detail":"was: off for Public","mode":"unattended"}
{"at":"2026-12-02T12:00:00Z","control":"defender-realtime","host":"here","action":"fix","outcome":"failed","detail":"tamper protection","mode":"unattended"}
{"at":"2026-10-01T12:00:00Z","control":"uac-prompt","host":"here","action":"fix","outcome":"fixed","detail":"long ago","mode":"unattended"}
`
	os.WriteFile(filepath.Join(env, "remediation-log.jsonl"), []byte(log), 0o640)
	os.WriteFile(filepath.Join(env, "acting-alone.json"), []byte(`{"at":"2026-12-02T12:00:00Z","host":"here","checked":5,"fixed":1,"left":1,"failed":1}`), 0o640)
	p = page()
	for _, want := range []string{"Last look: 2026-12-02 12:00 UTC on here, 5 protections checked; 1 protection switched back on, 1 protection left as you said you expect it, 1 protection could not be checked or fixed.",
		"again within a day", "Something keeps switching this off", "not fixed", "tamper protection", "was: off for &lt;b&gt;Public&lt;/b&gt;",
		"whitehat remediate -env &lt;this folder&gt; -undo uac-on", "whitehat will not switch this off again", `class="card alone"`} {
		if !strings.Contains(p, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Count(p, "again within a day") != 1 || strings.Contains(p, "asked for") || strings.Contains(p, "long ago") || strings.Contains(p, "<b>Public</b>") {
		t.Error("the card lists a change a person asked for, an old one, a repeat that is none, or shows a host's text unescaped")
	}

	// A day and more without a run is said.
	now = now.Add(48 * time.Hour)
	if p = page(); !strings.Contains(p, "the scheduled task may have stopped") {
		t.Error("a silent task is not mentioned")
	}

	// Switched off again: what it did stays readable, and nothing claims it still acts.
	charter("approve")
	if p = page(); !strings.Contains(p, "changes nothing by itself now") || strings.Contains(p, "Last look") {
		t.Error("the card after the rule was taken back")
	}
}
