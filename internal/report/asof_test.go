package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/snapshot"
)

// A host that was last read days ago has its findings marked as how it stood
// then, with the command that reads it again; a host read today has no note.
func TestAsOf(t *testing.T) {
	now := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| fresh | windows | high | |\n| far | windows | high | me@far.example |\n| nokey | windows | low | |\n\n"+
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n"), 0o640)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-09T1700Z-findings.json"),
		[]byte(`{"environment":"lab","generated_at":"2026-12-09T17:00:00Z","findings":[`+
			`{"key":"windows/far/updates","host":"far","category":"patch","severity":"critical","title":"far is missing an update","detail":"d","recommendation":"r"},`+
			`{"key":"windows/fresh/updates","host":"fresh","category":"patch","severity":"critical","title":"fresh is missing an update","detail":"d","recommendation":"r"}]}`), 0o640)
	for host, at := range map[string]time.Time{"fresh": now.Add(-2 * time.Hour), "far": now.Add(-4*24*time.Hour - time.Hour), "nokey": now.Add(-30 * time.Hour)} {
		s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: host, CollectedAt: at, Platform: "windows", Tables: map[string]snapshot.Table{}}
		if err := s.Save(filepath.Join(env, "inventory", host+"-"+at.Format("20060102T150405Z")+".json")); err != nil {
			t.Fatal(err)
		}
	}
	notes := hostsAsOf(env, now)
	if _, ok := notes["fresh"]; ok || len(notes) != 2 {
		t.Fatalf("notes = %+v", notes)
	}
	if n := notes["far"]; n.Ago != "4 days ago" || !strings.Contains(n.Text, "last read far on 2026-12-05 17:00 UTC, 4 days ago") || !strings.HasSuffix(n.Text, " -host far") || !strings.Contains(n.Text, "whitehat recheck -env ") {
		t.Errorf("far: %+v", n)
	}
	if n := notes["nokey"]; n.Ago != "1 day ago" || !strings.HasSuffix(n.Text, "Collect from nokey as you usually do and assess again.") {
		t.Errorf("nokey: %+v", n)
	}
	b, err := DashboardHTML(env, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	if !strings.Contains(page, "as far stood 4 days ago") || strings.Contains(page, "as fresh stood") || strings.Count(page, "Not read today.") != 1 { // nokey has no card: nothing was found or checked there
		t.Error("the page marks the wrong hosts as read a while ago")
	}
}
