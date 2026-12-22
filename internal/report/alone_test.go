package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/remediate"
	"whitehat/internal/snapshot"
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
	for _, want := range []string{"Last look: 2026-12-02 12:00 UTC on here, 5 checked; 1 put right, 1 left as you said you expect it, 1 could not be checked or fixed.",
		"again within a day", "Something keeps switching this off", "not fixed", "tamper protection", "was: off for &lt;b&gt;Public&lt;/b&gt;",
		"whitehat remediate -env &lt;this folder&gt; -undo uac-on", "whitehat remediate -env &lt;this folder&gt; -undo firewall-on", `class="card alone"`} {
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

// What another host's whitehat did alone is on the page, from the record in
// that host's newest inventory, and is told apart from this computer's.
func TestAloneOtherHosts(t *testing.T) {
	now := time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| here | windows | high |\n| there | windows | high |\n| third | windows | low |\n\n"+
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n"), 0o640)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-03T0700Z-findings.json"),
		[]byte(`{"environment":"lab","generated_at":"2026-12-03T07:00:00Z","findings":[]}`), 0o640)
	snap := func(host string, at time.Time, rows []map[string]string) {
		t.Helper()
		s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: host, CollectedAt: at, Platform: "windows", Tables: map[string]snapshot.Table{}}
		if rows != nil {
			s.Tables[remediate.AloneTable] = snapshot.Table{Source: "acting-alone", Rows: rows}
		}
		if err := s.Save(filepath.Join(env, "inventory", host+"-"+at.Format("20060102T150405Z")+".json")); err != nil {
			t.Fatal(err)
		}
	}
	page := func() string {
		t.Helper()
		b, err := DashboardHTML(env, now, nil)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// Inventories without the record, or with one that says "not allowed and
	// nothing done", put no card on the page.
	snap("here", now.Add(-2*time.Hour), nil)
	snap("third", now.Add(-2*time.Hour), []map[string]string{{"kind": "state", "allowed": "0"}})
	if strings.Contains(page(), "What whitehat did by itself") {
		t.Error("a card without anything to say")
	}

	snap("there", now.Add(-time.Hour), []map[string]string{
		{"kind": "state", "allowed": "1"},
		{"kind": "run", "at": "2026-12-03T06:00:00Z", "checked": "5", "fixed": "1", "left": "0", "failed": "0"},
		{"kind": "act", "at": "2026-12-03T06:00:00Z", "control": "uac-on", "outcome": "fixed", "detail": "was: <i>off</i>"},
		{"kind": "act", "at": "2026-12-03T06:00:00Z", "control": "env-acl", "outcome": "fixed", "detail": "never alone"},
		{"kind": "act", "at": "2026-12-03T05:00:00Z", "control": "choco-updates", "outcome": "fixed", "detail": "was: 2 packages have a newer version"},
	})
	p := page()
	for _, want := range []string{"What whitehat did by itself", "On this computer whitehat changes nothing by itself", "Other computers.",
		"<b>there</b>: As of its inventory of 2026-12-03 07:00 UTC: last look 2026-12-03 06:00 UTC, 5 checked; 1 put right.",
		"2026-12-03 06:00 UTC · there", "was: &lt;i&gt;off&lt;/i&gt;", "on there, from a window opened as administrator", "-env &lt;its folder&gt; -undo uac-on", `class="card alone"`,
		// An updater the owner ticked there is shown as an update, not as a protection.
		`The programs Chocolatey installed are up to date</b>: <span class="pill good">updated</span>`, "whitehat takes no update out again"} {
		if !strings.Contains(p, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(p, "never alone") || strings.Contains(p, "<b>third</b>") || strings.Contains(p, "<b>here</b>") {
		t.Error("the card shows a change whitehat never makes alone, or a host with nothing to say")
	}

	// A newer inventory in which the last run is long before the collection.
	snap("there", now.Add(-time.Minute), []map[string]string{
		{"kind": "state", "allowed": "1"},
		{"kind": "run", "at": "2026-12-01T06:00:00Z", "checked": "5", "fixed": "0", "left": "0", "failed": "0"},
	})
	if p = page(); !strings.Contains(p, "the scheduled task there may have stopped") || !strings.Contains(p, `class="card alone quiet-run"`) {
		t.Error("a task that stopped on another host is not mentioned")
	}
}

// A newer published version is a link in the page's head, on the live page only.
func TestUpdateLink(t *testing.T) {
	now := time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| here | windows | high |\n"), 0o640)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-03T0700Z-findings.json"),
		[]byte(`{"environment":"lab","generated_at":"2026-12-03T07:00:00Z","findings":[]}`), 0o640)
	old := Version
	Version = "0.3.13"
	defer func() { Version = old }()
	page := func(l *Live) string {
		b, err := DashboardHTML(env, now, l)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	p := page(&Live{Update: "0.4.0", UpdateURL: "https://example.test/releases/tag/v0.4.0"})
	if !strings.Contains(p, `href="https://example.test/releases/tag/v0.4.0"`) || !strings.Contains(p, "Update available: v0.4.0") || !strings.Contains(p, `rel="noopener noreferrer"`) {
		t.Error("the update link is missing")
	}
	if strings.Contains(p, "/run/update-now") || !strings.Contains(page(&Live{Update: "0.4.0", CanUpdate: true}), "/run/update-now") {
		t.Error("the button that installs it is not where it should be")
	}
	if strings.Contains(page(&Live{}), "Update available") || strings.Contains(page(nil), "Update available") {
		t.Error("an update link without an update")
	}
}

// Tasks that run but should be registered again are said to be a way to
// administrator rights only where one of them is.
func TestSelfWeakPage(t *testing.T) {
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| here | windows | high |\n"), 0o640)
	page := func(l *Live) string {
		b, err := DashboardHTML(env, now, l)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	battery := page(&Live{Self: []string{"\"whitehat agent round\" still runs, but not while this computer runs on battery"}, SelfWeak: true})
	risk := page(&Live{Self: []string{"\"whitehat live watch\" still runs, but starts whitehat with administrator rights through PowerShell"}, SelfWeak: true, SelfRisk: true})
	if !strings.Contains(battery, "should be registered again") || strings.Contains(battery, "gain administrator rights") || !strings.Contains(battery, "each line says when") {
		t.Error("battery only: the risk is said, or the heading is missing")
	}
	if !strings.Contains(risk, "gain administrator rights") {
		t.Error("the risk is not said")
	}
}
