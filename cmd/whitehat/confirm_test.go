package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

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
