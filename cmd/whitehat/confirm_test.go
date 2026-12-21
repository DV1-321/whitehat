package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/decide"
	"whitehat/internal/recheck"
	"whitehat/internal/snapshot"
)

// After an upgrade the task that acts alone reads this computer again, so
// that the new version's checks apply: once, then every six hours while the
// inventory is still an older version's.
func TestUpgradeDue(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	put := func(version string, at time.Time) {
		t.Helper()
		b, _ := json.Marshal(snapshot.Snapshot{Schema: snapshot.Schema, Host: "h1", CollectedAt: at, Platform: "windows",
			Collector: snapshot.Collector{Version: version}, Tables: map[string]snapshot.Table{}})
		if err := os.WriteFile(filepath.Join(env, "inventory", "h1-"+at.Format("20060102T150405Z")+".json"), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if upgradeDue(env, "h1", now) {
		t.Fatal("due with no inventory")
	}
	put("0.0.1", now.Add(-5*time.Hour))
	if !upgradeDue(env, "h1", now) {
		t.Fatal("an inventory of an older whitehat, and nothing read since")
	}
	recheck.Save(env, recheck.Status{Started: now.Add(-time.Hour), Host: "h1", Error: "no."})
	if upgradeDue(env, "h1", now) {
		t.Fatal("tried again within six hours")
	}
	if !upgradeDue(env, "h1", now.Add(6*time.Hour)) {
		t.Fatal("not tried again after six hours")
	}
	put(Version, now.Add(-time.Minute))
	if upgradeDue(env, "h1", now.Add(6*time.Hour)) {
		t.Fatal("due though this version read it last")
	}
}

// The task that acts alone reads this computer again when a fix made here
// waits to be confirmed: once after the fix, then every six hours.
func TestConfirmDue(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| h1 | windows | high |\n"), 0o640)
	if confirmDue(env, "h1", now) {
		t.Fatal("due with no fix made")
	}
	os.WriteFile(filepath.Join(env, "remediation-log.jsonl"), []byte(`{"at":"2026-12-02T10:00:00Z","control":"firewall-on","host":"h1","action":"fix","outcome":"fixed","mode":"asked"}`+"\n"), 0o640)
	if !confirmDue(env, "h1", now) {
		t.Fatal("a fix waits and nothing was read since")
	}
	// A reading before the fix says nothing about it.
	recheck.Save(env, recheck.Status{Started: now.Add(-3 * time.Hour), Host: "h1"})
	if !confirmDue(env, "h1", now) {
		t.Fatal("a reading from before the fix counted")
	}
	// One tried since the fix is not tried again within six hours.
	recheck.Save(env, recheck.Status{Started: now.Add(-time.Hour), Host: "h1", Error: "no."})
	if confirmDue(env, "h1", now) {
		t.Fatal("tried again within six hours")
	}
	if !confirmDue(env, "h1", now.Add(6*time.Hour)) {
		t.Fatal("not tried again after six hours")
	}
	// An inventory collected after the fix: the next assessment says it, and
	// until then it still waits.
	os.WriteFile(filepath.Join(env, "inventory", "h1-20261202T110000Z.json"), []byte("{}"), 0o640)
	if confirmDue(env, "h1", now) {
		t.Fatal("tried again within six hours, with a newer inventory")
	}
}

// The confirm window shows each finding under the title and severity the
// newest assessment gives it, not those a program could have written into
// the answer; the answer's own title is shown beside it where it differs.
func TestConfirmListTitles(t *testing.T) {
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-20T1200Z-findings.json"), []byte(`{"environment":"lab","generated_at":"2026-12-20T12:00:00Z","findings":[`+
		`{"key":"windows/pc1/security-center","host":"pc1","severity":"critical","title":"Microsoft Defender is switched off on pc1"},`+
		`{"key":"outside/pc1/open","host":"pc1","severity":"low","title":"pc1 offers port 8080"}]}`), 0o640)
	at := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	waiting := []decide.Decision{
		{Key: "windows/pc1/security-center", Host: "pc1", Severity: "low", Title: "A printer driver is old", At: at, Verdict: "expected"},
		{Key: "outside/pc1/open", Host: "pc1", Severity: "low", Title: "pc1 offers port 8080", At: at, Verdict: "expected"},
		{Key: "gone/pc1/x", Host: "pc1", Severity: "medium", Title: "Something gone", At: at, Verdict: "expected"},
	}
	list, n := confirmList(env, waiting)
	if n != 3 {
		t.Errorf("findings: %d", n)
	}
	for _, want := range []string{
		" 1. [critical] pc1: Microsoft Defender is switched off on pc1\n    about Windows' updates and protection (whitehat's own words for this kind of finding)\n    the answer itself calls it \"A printer driver is old\"\n",
		" 2. [low] pc1: pc1 offers port 8080\n    about ports that another computer can reach (whitehat's own words for this kind of finding)\n    answered 2026-12-20 12:30 UTC\n",
		" 3. [medium] pc1: Something gone\n    whitehat has no words of its own for this kind of finding (\"gone\")\n    this finding is not in the newest assessment",
	} {
		if !strings.Contains(list, want) {
			t.Errorf("no %q in:\n%s", want, list)
		}
	}
}
