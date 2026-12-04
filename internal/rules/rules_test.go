package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/snapshot"
)

var at = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func sample() Rule {
	return Rule{ID: "remote-tools", Title: "A remote-control program is installed", Why: "Remote-control programs are what support scammers ask people to install.",
		Todo: "Remove it unless you use it.", Severity: "Medium", OS: "windows", Table: "programs",
		Match: []Cond{{Column: "name", Op: "contains", Value: "AnyDesk"}}, Show: []string{"name", "version"}, Author: "model m"}
}

func snap(platform string, programs ...string) *snapshot.Snapshot {
	var rows []map[string]string
	for _, p := range programs {
		rows = append(rows, map[string]string{"name": p, "version": "7"})
	}
	return &snapshot.Snapshot{Host: "pc1", Platform: platform, Tables: map[string]snapshot.Table{"programs": {Rows: rows}}}
}

func TestEval(t *testing.T) {
	r := sample()
	if err := r.Normalize(); err != nil {
		t.Fatal(err)
	}
	hit, raised, applies := r.Eval(snap("windows", "Notes", "anydesk 9", "AnyDesk"))
	if !applies || !raised || hit.Rows != 2 || hit.Lines[0] != "name=anydesk 9, version=7" {
		t.Errorf("hit %+v raised %v applies %v", hit, raised, applies)
	}
	if _, raised, applies := r.Eval(snap("windows", "Notes")); raised || !applies {
		t.Error("raised without a match")
	}
	// Another kind of host, and a host whose inventory lacks the table: unknown, not fine and not a finding.
	if _, raised, applies := r.Eval(snap("linux", "AnyDesk")); raised || applies {
		t.Error("applied to another platform")
	}
	if _, raised, applies := r.Eval(&snapshot.Snapshot{Platform: "windows", Tables: map[string]snapshot.Table{}}); raised || applies {
		t.Error("applied without the table")
	}
	r.When = "none"
	if _, raised, _ := r.Eval(snap("windows", "Notes")); !raised {
		t.Error("when none: not raised although nothing matches")
	}
	any := Cond{Column: "name", Op: "contains-any", Value: "anydesk|TeamViewer"}
	if !any.holds(map[string]string{"name": "TeamViewer 15"}) || any.holds(map[string]string{"name": "Notes"}) {
		t.Error("contains-any")
	}
	n := Rule{Match: []Cond{{Column: "port", Op: "below", Value: "1024"}}}
	if !n.Match[0].holds(map[string]string{"port": "80"}) || n.Match[0].holds(map[string]string{"port": "x"}) || n.Match[0].holds(map[string]string{"port": "8080"}) {
		t.Error("numbers")
	}
}

func TestNormalizeRefuses(t *testing.T) {
	for name, change := range map[string]func(*Rule){
		"a link":            func(r *Rule) { r.Why = "See https://example.org for what to do about this." },
		"a command":         func(r *Rule) { r.Todo = "Run `Remove-Item` on it now." },
		"critical":          func(r *Rule) { r.Severity = "critical" },
		"no comparison":     func(r *Rule) { r.Match = nil },
		"a made-up op":      func(r *Rule) { r.Match[0].Op = "matches" },
		"a table path":      func(r *Rule) { r.Table = "../charter" },
		"a one-letter word": func(r *Rule) { r.Match[0].Value = "a" },
		"a bad id":          func(r *Rule) { r.ID = "Remote Tools" },
	} {
		r := sample()
		change(&r)
		if err := r.Normalize(); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	r := sample()
	r.Title = "A remote-control\nprogram ## is installed"
	if err := r.Normalize(); err != nil || strings.ContainsAny(r.Title, "\n\r") {
		t.Errorf("title %q: %v", r.Title, err)
	}
}

// A draft checks nothing, and becomes a check only by the hash of the file
// the owner was shown.
func TestDraftApprove(t *testing.T) {
	env := t.TempDir()
	sum, err := SaveDraft(env, sample(), at)
	if err != nil {
		t.Fatal(err)
	}
	if len(Load(env)) != 0 || len(Drafts(env)) != 1 {
		t.Fatalf("after drafting: %d checks, %d drafts", len(Load(env)), len(Drafts(env)))
	}
	if _, err := SaveDraft(env, sample(), at); err == nil {
		t.Error("a second draft of the same name was accepted")
	}
	if _, err := Approve(env, "remote-tools", strings.Repeat("0", 64), at); err == nil {
		t.Error("approved with the wrong hash")
	}
	// A draft changed after it was shown is not what was read.
	p := filepath.Join(env, Dir, draftsDir, "remote-tools.json")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), "AnyDesk", "Windows", 1)), 0o640)
	if _, err := Approve(env, "remote-tools", sum, at); err == nil {
		t.Error("approved a draft that changed after it was shown")
	}
	os.WriteFile(p, b, 0o640)
	// A draft copied into the folder of checks does not count.
	os.WriteFile(filepath.Join(env, Dir, "remote-tools.json"), b, 0o640)
	if len(Load(env)) != 0 {
		t.Error("an unapproved file counted as a check")
	}
	os.Remove(filepath.Join(env, Dir, "remote-tools.json"))
	r, err := Approve(env, "remote-tools", sum, at)
	if err != nil || r.Approved.IsZero() {
		t.Fatalf("approve: %v", err)
	}
	if got := Load(env); len(got) != 1 || len(Drafts(env)) != 0 || !strings.Contains(got[0].Origin(), "written by model m and approved by you on 2026-12-03") {
		t.Errorf("after approving: %+v", got)
	}
	text := Describe(r, map[string]*snapshot.Snapshot{"pc1": snap("windows", "AnyDesk"), "pc2": snap("linux")})
	if !strings.Contains(text, "pc1: WOULD RAISE A FINDING (1 matching rows)") || !strings.Contains(text, "pc2: does not apply") {
		t.Errorf("describe:\n%s", text)
	}
	if what, err := Remove(env, "remote-tools"); err != nil || what != "check" || len(Load(env)) != 0 {
		t.Errorf("remove: %s %v", what, err)
	}
}
