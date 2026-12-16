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

// After several "I expect this" in a row about one finding, the owner may
// say "always expect this here". It then stays set aside when it lists
// something more, and comes back when it gets more severe. It is never
// offered for a critical finding or a warning sign.
func TestAlwaysExpected(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	list := func(key, sev string, what ...string) assess.Finding {
		return assess.Finding{Key: key, Host: "h1", Severity: sev, Title: "a list on h1", Detail: "It lists things.", Substance: what}
	}
	const key = "inventory/h1/list"
	write := func(fs ...assess.Finding) {
		t.Helper()
		b, _ := json.Marshal(pastRun{Environment: "lab", At: now.Add(-time.Hour), Findings: fs})
		if err := os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1100Z-findings.json"), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	answer := func(f assess.Finding, verdict, via string, standing bool, at time.Time) error {
		_, err := decide.Add(env, decide.Decision{Key: f.Key, Host: f.Host, Title: f.Title, Detail: f.Detail, Severity: f.Severity, Verdict: verdict, Via: via,
			Standing: standing, Substance: decide.Substance(f.Substance, f.Title, f.Detail)}, at)
		return err
	}
	open := func() int {
		t.Helper()
		fs, _, _, err := Open(env, now)
		if err != nil {
			t.Fatal(err)
		}
		return len(fs)
	}
	if signOf(list(key, "medium")) != "" {
		t.Fatal("the test's finding is a warning sign; pick another key")
	}

	write(list(key, "medium", "a"))
	if ok, _ := Always(env, key, now); ok {
		t.Fatal("offered before any answer")
	}
	answer(list(key, "medium", "a"), "expected", "", false, now.Add(-50*time.Minute))
	write(list(key, "medium", "a", "b"))
	if ok, _ := Always(env, key, now); ok || open() != 1 {
		t.Fatal("offered after one answer, or one more thing was not asked about")
	}
	answer(list(key, "medium", "a", "b"), "expected", "phone view", false, now.Add(-45*time.Minute))
	if ok, _ := Always(env, key, now); ok {
		t.Fatal("an answer from another device was counted")
	}
	answer(list(key, "medium", "a", "b"), "expected", "", false, now.Add(-40*time.Minute))
	write(list(key, "medium", "a", "b", "c"))
	if ok, why := Always(env, key, now); !ok || open() != 1 {
		t.Fatalf("not offered after two answers in a row: %s", why)
	}
	if err := answer(list(key, "medium", "a", "b", "c"), "expected", "", true, now.Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if open() != 0 {
		t.Fatal("still open after always")
	}
	write(list(key, "medium", "a", "b", "c", "d"))
	if open() != 0 {
		t.Error("one more thing opened a finding the owner always expects")
	}
	if ok, _ := Always(env, key, now); ok {
		t.Error("offered again although the owner said so")
	}
	write(list(key, "high", "a", "b", "c", "d"))
	if open() != 1 {
		t.Error("a more severe finding stayed set aside")
	}
	write(list(key, "medium", "a"))
	answer(list(key, "medium", "a"), "unexpected", "", false, now.Add(-20*time.Minute))
	if ok, _ := Always(env, key, now); ok || open() != 1 {
		t.Error("\"not expected\" did not take it back")
	}

	// Never for a critical finding, from whatever answers; nor kept as one.
	const crit = "inventory/h1/worst"
	write(list(crit, "critical", "a"))
	answer(list(crit, "critical", "a"), "expected", "", false, now.Add(-15*time.Minute))
	answer(list(crit, "critical", "a"), "expected", "", false, now.Add(-14*time.Minute))
	if ok, _ := Always(env, crit, now); ok {
		t.Error("offered for a critical finding")
	}
	if err := answer(list(crit, "critical", "a"), "expected", "", true, now); err == nil {
		t.Error("a standing answer about a critical finding was kept")
	}
	if err := answer(list(key, "medium", "a"), "expected", "phone view", true, now); err == nil {
		t.Error("a standing answer from another device was kept")
	}

	// Never for a warning sign.
	sign := assess.Finding{Key: "events/h1/service-path", Host: "h1", Severity: "high", Title: "services from a user folder", Detail: "x", Substance: []string{"a"}}
	if signOf(sign) == "" {
		t.Skip("the test's warning sign is no longer one")
	}
	write(sign)
	answer(sign, "expected", "", false, now.Add(-10*time.Minute))
	answer(sign, "expected", "", false, now.Add(-9*time.Minute))
	if ok, _ := Always(env, sign.Key, now); ok {
		t.Error("offered for a warning sign")
	}
	// Nor for a finding about someone acting on the host: one more address
	// that signed in is a new question, whatever was said about the others.
	for _, k := range []string{"ssh/h1/unknown-source", "events/h1/failed-logons", "change/h1/users", "autostart/h1/temp", "pattern/h1/slow"} {
		f := list(k, "medium", "a")
		write(f)
		answer(f, "expected", "", false, now.Add(-8*time.Minute))
		answer(f, "expected", "", false, now.Add(-7*time.Minute))
		if ok, _ := Always(env, k, now); ok {
			t.Errorf("offered for %s", k)
		}
		kept := decide.Decision{Key: k, Host: "h1", Severity: "medium", Verdict: "expected", Standing: true, Substance: []string{"a"}}
		if !covers(&kept, f) || covers(&kept, list(k, "medium", "a", "b")) {
			t.Errorf("%s: a standing answer must speak for what was shown and nothing more", k)
		}
	}
	if perShowing(list("ssh-in/h1/h2", "low")) || perShowing(list(key, "medium")) {
		t.Error("a habit or a plain list is answered each time")
	}
	d := decide.Decision{Key: sign.Key, Host: "h1", Severity: "high", Verdict: "expected", Standing: true, Substance: []string{"a"}}
	more := sign
	more.Substance = []string{"a", "b"}
	if covers(&d, more) {
		t.Error("a standing answer spoke for a warning sign that lists more")
	}
}
