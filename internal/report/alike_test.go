package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
)

// With auto_answers: alike, a finding the owner answered "I expect this"
// three times in a row is set aside when it lists something more. Without the
// rule it is not, and never a more severe one, a critical one or one about
// someone acting on the host.
func TestAnswersAlike(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	charter := func(rule string) {
		t.Helper()
		text := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| h1 | windows | high |\n\n" +
			"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n" + rule
		if err := os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(text), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	list := func(key, sev string, what ...string) assess.Finding {
		return assess.Finding{Key: key, Host: "h1", Severity: sev, Title: "a list on h1", Detail: "It lists things.", Substance: what}
	}
	write := func(fs ...assess.Finding) {
		t.Helper()
		b, _ := json.Marshal(pastRun{Environment: "lab", At: now.Add(-time.Hour), Findings: fs})
		if err := os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1100Z-findings.json"), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	answer := func(f assess.Finding, verdict string, at time.Time) {
		t.Helper()
		if _, err := decide.Add(env, decide.Decision{Key: f.Key, Host: f.Host, Title: f.Title, Detail: f.Detail, Severity: f.Severity, Verdict: verdict,
			Substance: decide.Substance(f.Substance, f.Title, f.Detail)}, at); err != nil {
			t.Fatal(err)
		}
	}
	open := func() int {
		t.Helper()
		fs, _, _, err := Open(env, now)
		if err != nil {
			t.Fatal(err)
		}
		return len(fs)
	}
	const key = "inventory/h1/list"
	charter("| auto_answers | alike |\n")
	answer(list(key, "medium", "a"), "expected", now.Add(-50*time.Minute))
	answer(list(key, "medium", "a", "b"), "expected", now.Add(-40*time.Minute))
	write(list(key, "medium", "a", "b", "c"))
	if open() != 1 || len(SetAside(env, now)) != 0 {
		t.Fatal("set aside after two answers")
	}
	answer(list(key, "medium", "a", "b", "c"), "expected", now.Add(-30*time.Minute))
	write(list(key, "medium", "a", "b", "c", "d"))
	if open() != 0 {
		t.Fatal("not set aside after three answers in a row")
	}
	if got := SetAside(env, now); len(got) != 1 || got[0].Key != key {
		t.Fatalf("the list of what was set aside: %+v", got)
	}
	if e := Effect(env, key, now); e == "" || !contains(e, "by itself") {
		t.Errorf("the effect does not say whitehat did it: %q", e)
	}
	charter("")
	if open() != 1 {
		t.Error("set aside without the charter's rule")
	}
	charter("| auto_answers | alike |\n")
	write(list(key, "high", "a", "b", "c", "d"))
	if open() != 1 {
		t.Error("a more severe finding was set aside")
	}
	write(list(key, "medium", "a", "b", "c", "d"))
	answer(list(key, "medium", "a"), "unexpected", now.Add(-20*time.Minute))
	if open() != 1 {
		t.Error("\"not expected\" did not end it")
	}

	// Never a finding about someone acting on the host.
	const ssh = "ssh/h1/unknown-source"
	for i := 0; i < 3; i++ {
		answer(list(ssh, "medium", "a"), "expected", now.Add(time.Duration(i-15)*time.Minute))
	}
	write(list(ssh, "medium", "a", "b"))
	if open() != 1 {
		t.Error("a sign-in from one more address was set aside")
	}
	// Never a critical one.
	const crit = "inventory/h1/worst"
	for i := 0; i < 3; i++ {
		answer(list(crit, "critical", "a"), "expected", now.Add(time.Duration(i-10)*time.Minute))
	}
	write(list(crit, "critical", "a", "b"))
	if open() != 1 {
		t.Error("a critical finding was set aside")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
