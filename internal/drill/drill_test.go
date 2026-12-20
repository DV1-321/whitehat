package drill

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
)

var now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

// The drill passes on this build, and leaves nothing behind.
func TestDrillPasses(t *testing.T) {
	before, _ := filepath.Glob(filepath.Join(os.TempDir(), "whitehat-drill-*"))
	r := Run("", now)
	if len(r.Checks) != 11 {
		t.Fatalf("checks: %+v", r.Checks)
	}
	for _, c := range r.Checks {
		if !c.OK {
			t.Errorf("%s missed: %s", c.Part, c.Note)
		}
		if agent.DrillPart(c.Part) == "" {
			t.Errorf("part %q has no words", c.Part)
		}
	}
	if d := r.Record("1.2.3"); d.Passed != 11 || len(d.Failed) != 0 || d.Version != "1.2.3" {
		t.Errorf("record: %+v", d)
	}
	if text := r.Text(); !strings.Contains(text, "The drill passed") || strings.Contains(text, "FAILED") {
		t.Errorf("text:\n%s", text)
	}
	after, _ := filepath.Glob(filepath.Join(os.TempDir(), "whitehat-drill-*"))
	if len(after) != len(before) {
		t.Errorf("the temporary folder was left behind: %v", after)
	}
}

// A drill says what it missed, by the name of the part.
func TestDrillSaysWhatFailed(t *testing.T) {
	r := &Result{At: now, Checks: []Check{{Part: "watch", OK: true}, {Part: "assess", Note: "it did not report the cleared log"}}}
	if f := r.Failed(); len(f) != 1 || f[0] != "assess" {
		t.Fatalf("failed: %v", f)
	}
	text := r.Text()
	for _, want := range []string{"FAILED   the assessment: it did not report the cleared log", "works    the live watch", "FAILED in 1 of 2 parts"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
}

// What the real folder cannot show is said, and does not fail the drill.
func TestReads(t *testing.T) {
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| pc1 | windows | high |\n| pc2 | windows | high |\n"), 0o640)
	s := inventory(now.Add(-time.Hour), false)
	s.Host = "pc1"
	s.Warnings = []string{"not-elevated: some tables need administrator rights"}
	tb := s.Tables["events_security"]
	tb.Error = "access denied"
	s.Tables["events_security"] = tb
	if err := s.Save(filepath.Join(env, "inventory", "pc1-"+s.CollectedAt.Format("20060102T150405Z")+".json")); err != nil {
		t.Fatal(err)
	}
	r := (&Result{At: now}).reads(env, now)
	got := strings.Join(r.Blind, "\n")
	for _, want := range []string{"pc1: one inventory only", "pc1: the collector ran without administrator rights", "pc1: the newest inventory could not read events_security", "pc2: no inventory", "No live watch has run"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if len(r.Failed()) != 0 {
		t.Error("a blind spot failed the drill")
	}
}
