package charter

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func template(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	tpl, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "templates", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(tpl), "\r\n", "\n")
}

// A rules table under a heading with a slip in it was left out without a
// word, and every rule in it with it.
func TestMisspelledHeadingIsNamed(t *testing.T) {
	text := template(t)
	if !strings.Contains(text, "\n## Rules\n") {
		t.Fatal("the template has no Rules heading to try this on")
	}
	if _, err := Parse(text); err != nil {
		t.Fatalf("the template itself: %v", err)
	}
	_, err := Parse(strings.Replace(text, "\n## Rules\n", "\n## Rulse\n", 1))
	if err == nil || !strings.Contains(err.Error(), "## Rules") || !strings.Contains(err.Error(), "## rulse") {
		t.Errorf("a misspelled heading: %v", err)
	}
	// A section of the owner's own, with a table, is theirs to have.
	own := text + "\n## My notes\n\n| what | when |\n|---|---|\n| router bought | 2024 |\n"
	if _, err := Parse(own); err != nil {
		t.Errorf("a section of the owner's own: %v", err)
	}
	for in, want := range map[string]string{"rules": "", "rule": "Rules", "host": "Hosts", "crown jewel": "Crown jewels", "expected listener": "Expected listeners", "my notes": "", "contacts": ""} {
		if got := misspelled(in); got != want {
			t.Errorf("misspelled(%q) = %q, want %q", in, got, want)
		}
	}
}

// A row that is only inside a comment is not the charter's row: a press in
// Settings wrote over the comment, found nothing changed, and failed.
func TestSetRowLeavesACommentAlone(t *testing.T) {
	text := template(t)
	var kept []string
	for _, l := range strings.Split(text, "\n") {
		if !shareRowRe.MatchString(l) {
			kept = append(kept, l)
		}
	}
	comment := "<!--\n| share_decisions | off |\n-->"
	text = strings.Join(kept, "\n") + "\n" + comment + "\n"
	path := filepath.Join(t.TempDir(), "CHARTER.md")
	if err := os.WriteFile(path, []byte(text), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := SetShareDecisions(path, true, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil || c.Rules.ShareDecisions != "pool" {
		t.Fatalf("after the press: %v %v", c, err)
	}
	now, _ := os.ReadFile(path)
	if !strings.Contains(string(now), comment) {
		t.Error("the comment was changed")
	}
}
