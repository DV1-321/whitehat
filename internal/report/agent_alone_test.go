package report

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"whitehat/internal/remediate"
	"whitehat/internal/snapshot"
)

// The agent's list reads what other hosts' own whitehat reported about acting
// alone, and reaches none of them.
func TestAgentStateReadsOtherHostsRecord(t *testing.T) {
	now := time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| there | windows | high |\n| quiet | windows | high |\n| fine | windows | low |\n\n"+
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n| notifications | urgent |\n"), 0o640)
	snap := func(host string, rows []map[string]string) {
		t.Helper()
		at := now.Add(-time.Hour)
		s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: host, CollectedAt: at, Platform: "windows", Tables: map[string]snapshot.Table{
			remediate.AloneTable: {Source: "acting-alone", Rows: rows}}}
		if err := s.Save(filepath.Join(env, "inventory", host+"-"+at.Format("20060102T150405Z")+".json")); err != nil {
			t.Fatal(err)
		}
	}
	snap("there", []map[string]string{
		{"kind": "state", "allowed": "1"},
		{"kind": "run", "at": "2026-12-03T06:00:00Z", "checked": "5", "fixed": "1", "left": "0", "failed": "1"},
		{"kind": "act", "at": "2026-12-03T02:00:00Z", "control": "defender-realtime", "outcome": "fixed", "detail": "x"},
		{"kind": "act", "at": "2026-12-03T06:00:00Z", "control": "defender-realtime", "outcome": "fixed", "detail": "x"},
		{"kind": "act", "at": "2026-12-03T05:00:00Z", "control": "firewall-on", "outcome": "failed", "detail": "x"},
		{"kind": "act", "at": "2026-12-03T04:00:00Z", "control": "uac-on", "outcome": "failed", "detail": "x"},
		{"kind": "act", "at": "2026-12-03T06:00:00Z", "control": "uac-on", "outcome": "fixed", "detail": "x"},
		{"kind": "act", "at": "2026-11-20T06:00:00Z", "control": "uac-prompt", "outcome": "failed", "detail": "long ago"},
		// An update that did not finish, and one that left a program stopped.
		{"kind": "act", "at": "2026-12-03T06:00:00Z", "control": "choco-updates", "outcome": "failed", "detail": "the fix failed: exit 1"},
		{"kind": "act", "at": "2026-12-03T06:00:00Z", "control": "maker-updates", "outcome": "failed", "detail": "1 program has a newer build; " + remediate.Down + "Docker Desktop"},
	})
	snap("quiet", []map[string]string{{"kind": "state", "allowed": "1"}})
	snap("fine", []map[string]string{{"kind": "state", "allowed": "1"},
		{"kind": "run", "at": "2026-12-03T06:30:00Z", "checked": "5", "fixed": "0", "left": "0", "failed": "0"}})

	s, err := AgentState(env, now)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, a := range s.Alone {
		got[a.Host+" "+a.Kind] = a.Titles
		if a.AsOf.IsZero() {
			t.Errorf("%s: another host's note without the inventory it is from", a.Host)
		}
	}
	if len(got) != 5 || len(got["there again"]) != 1 || len(got["there failed"]) != 1 || len(got["there update-failed"]) != 1 || len(got["there update-down"]) != 1 {
		t.Fatalf("notes: %v", got)
	}
	if got["there again"][0] != "Microsoft Defender real-time protection is on" || got["there failed"][0] != "Windows Firewall is on for every network type" ||
		got["there update-failed"][0] != "The programs Chocolatey installed are up to date" || got["there update-down"][0] != "Tailscale, Docker Desktop and Google Chrome run their makers' newest builds" {
		t.Errorf("titles: %v", got)
	}
	if _, ok := got["quiet silent"]; !ok {
		t.Errorf("a host that may act alone and never ran is not noted: %v", got)
	}
	if !s.NotifyOn || s.NotifySet {
		t.Errorf("messages: on=%v set=%v", s.NotifyOn, s.NotifySet)
	}
}
