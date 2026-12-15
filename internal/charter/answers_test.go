package charter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoteAnswers(t *testing.T) {
	base, err := os.ReadFile(filepath.Join("..", "..", "templates", "CHARTER.md"))
	if err != nil {
		t.Skip(err)
	}
	load := func(rows string) (*Charter, error) {
		p := filepath.Join(t.TempDir(), "CHARTER.md")
		s := strings.Replace(string(base), "| read_secret_contents", rows+"| read_secret_contents", 1)
		if rows != "" && s == string(base) {
			t.Skip("the template has no read_secret_contents row to add rows before")
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(p)
	}
	if c, err := load(""); err != nil || c.Rules.RemoteAnswers != "off" {
		t.Fatalf("default: %v %v", c, err)
	}
	c, err := load("| remote_view | tailnet |\n| remote_answers | questions |\n")
	if err != nil || c.Rules.RemoteAnswers != "questions" {
		t.Fatalf("both rows: %v", err)
	}
	if c.Rules.FixesAway() || !c.Rules.AnswersAway() {
		t.Error("questions: answers only, no fixes")
	}
	if c, err := load("| remote_view | tailnet |\n| remote_answers | fixes |\n"); err != nil || !c.Rules.FixesAway() || !c.Rules.AnswersAway() {
		t.Fatalf("fixes: %v", err)
	}
	if _, err := load("| remote_answers | fixes |\n"); err == nil {
		t.Error("fixes without the view were accepted")
	}
	if _, err := load("| remote_answers | questions |\n"); err == nil {
		t.Error("answers without the view were accepted")
	}
	if _, err := load("| remote_view | tailnet |\n| remote_answers | everything |\n"); err == nil {
		t.Error("an unknown value was accepted")
	}
}
