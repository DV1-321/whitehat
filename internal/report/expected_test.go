package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
)

// "I expect this", given at this computer, takes a finding out of the open
// ones for as long as it is about the same things. One thing more, a higher
// severity, an answer from another device or a second warning sign on the
// host: open again.
func TestExpectedFindings(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	const one = `"Updater" runs "C:\Users\a\AppData\Local\Temp\up.exe"`
	const two = `"Other" runs "C:\Users\a\Downloads\o.exe"`
	svc := func(sev string, what ...string) assess.Finding {
		var lines []string
		for i, w := range what {
			lines = append(lines, w+" (installed 2026-11-1"+string(rune('0'+i))+")")
		}
		return assess.Finding{Key: "events/h1/service-path", Host: "h1", Category: "events", Severity: sev,
			Title: "services from a user folder", Detail: "Why it matters:\n- " + strings.Join(lines, "\n- "), Substance: what}
	}
	plain := assess.Finding{Key: "kernel/h1/secureboot", Host: "h1", Severity: "medium", Title: "Secure Boot is off on h1", Detail: "It is off."}
	write := func(fs ...assess.Finding) {
		t.Helper()
		b, _ := json.Marshal(pastRun{Environment: "lab", At: now.Add(-time.Hour), Findings: fs})
		if err := os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1100Z-findings.json"), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	answer := func(f assess.Finding, verdict, via string, at time.Time) {
		t.Helper()
		d := decide.Decision{Key: f.Key, Host: f.Host, Title: f.Title, Detail: f.Detail, Severity: f.Severity, Verdict: verdict, Via: via,
			Substance: decide.Substance(f.Substance, f.Title, f.Detail)}
		if _, err := decide.Add(env, d, at); err != nil {
			t.Fatal(err)
		}
	}
	keys := func() string {
		t.Helper()
		open, _, _, err := Open(env, now)
		if err != nil {
			t.Fatal(err)
		}
		var k []string
		for _, f := range open {
			k = append(k, f.Key)
		}
		return strings.Join(k, " ")
	}
	const both = "events/h1/service-path kernel/h1/secureboot"

	write(svc("high", one), plain)
	if got := keys(); got != both {
		t.Fatalf("before any answer: %s", got)
	}
	answer(svc("high", one), "expected", "", now.Add(-30*time.Minute))
	if got := keys(); got != "kernel/h1/secureboot" {
		t.Errorf("an expected finding is still open: %s", got)
	}
	if got := Unexpected(env, []assess.Finding{svc("high", one), plain}); len(got) != 1 || got[0].Key != plain.Key {
		t.Errorf("Unexpected: %+v", got)
	}
	if e := Effect(env, "events/h1/service-path", now); !strings.Contains(e, "no longer counted as open") {
		t.Errorf("effect: %s", e)
	}

	// The page: out of the score and the warning signs, and listed apart.
	page := func() string {
		t.Helper()
		out, err := DashboardHTML(env, now, &Live{})
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	p := page()
	for _, want := range []string{`aria-label="Security score 95 out of 100`, "You said you expect these", "expected 2026-12-02", "I do not expect this after all"} {
		if !strings.Contains(p, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(p, "a service was installed from a temporary or per-user folder") {
		t.Error("the page still warns about the expected finding")
	}

	// The same service installed again on another day is the same thing.
	again := svc("high", one)
	again.Detail = strings.ReplaceAll(again.Detail, "2026-11-10", "2026-12-01")
	write(again, plain)
	if got := keys(); got != "kernel/h1/secureboot" {
		t.Errorf("a new date opened it again: %s", got)
	}
	// One more service: open again, and the page says why.
	write(svc("high", one, two), plain)
	if got := keys(); got != both {
		t.Errorf("a second service stayed quiet: %s", got)
	}
	if p := page(); !strings.Contains(p, "It is open all the same: it is about something more") {
		t.Error("the page does not say why an answered finding is open")
	}
	// Fewer things than answered for stay covered; a higher severity does not.
	answer(svc("high", one, two), "expected", "", now.Add(-20*time.Minute))
	write(svc("high", two), plain)
	if got := keys(); got != "kernel/h1/secureboot" {
		t.Errorf("a part of what was answered opened again: %s", got)
	}
	write(svc("critical", two), plain)
	if got := keys(); got != both {
		t.Errorf("a more severe finding stayed quiet: %s", got)
	}

	// A finding without a list goes by its words.
	write(svc("high", two), plain)
	answer(plain, "expected", "", now.Add(-10*time.Minute))
	if got := keys(); got != "" {
		t.Errorf("both answered, still open: %s", got)
	}
	changed := plain
	changed.Detail = "It is off, and the key was changed."
	write(svc("high", two), changed)
	if got := keys(); got != "kernel/h1/secureboot" {
		t.Errorf("other words stayed quiet: %s", got)
	}

	// "I do not expect this" opens it again; so does an answer from elsewhere.
	write(svc("high", two), plain)
	answer(plain, "unexpected", "", now.Add(-5*time.Minute))
	if got := keys(); got != "kernel/h1/secureboot" {
		t.Errorf("after a no: %s", got)
	}
	answer(plain, "expected", "phone view", now.Add(-4*time.Minute))
	if got := keys(); got != "kernel/h1/secureboot" {
		t.Errorf("an answer from another device quieted a finding: %s", got)
	}
	if e := Effect(env, plain.Key, now); !strings.Contains(e, "only an answer given at the computer") {
		t.Errorf("effect of a remote answer: %s", e)
	}

	// Two different warning signs on one host are the alert, whatever was answered.
	cleared := assess.Finding{Key: "events/h1/log-cleared", Host: "h1", Severity: "high", Title: "Someone cleared a log", Detail: "Cleared."}
	write(svc("high", two), cleared)
	answer(cleared, "expected", "", now.Add(-3*time.Minute))
	if got := keys(); got != "events/h1/service-path events/h1/log-cleared" {
		t.Errorf("a likely compromise was quieted: %s", got)
	}
	if e := Effect(env, cleared.Key, now); !strings.Contains(e, "the signs of a likely compromise") {
		t.Errorf("effect on a host with two signs: %s", e)
	}
	if p := page(); !strings.Contains(p, "an answer never sets those aside") {
		t.Error("the page does not say why the signs stay open")
	}
	// On its own, the same sign is quiet.
	write(cleared)
	if got := keys(); got != "" {
		t.Errorf("one expected sign alone: %s", got)
	}
}

// An answer kept by a version that did not store what the finding was about
// is read from the detail it was given on.
func TestAnswersOfOlderVersions(t *testing.T) {
	old := decide.Decision{Verdict: "expected", Severity: "high", Title: "1 service was installed",
		Detail: "Text:\n- \"Updater\" runs \"C:\\Temp\\up.exe\" (installed 2026-11-12)"}
	if !old.Covers("high", []string{`"Updater" runs "C:\Temp\up.exe"`}, "1 service was installed", "Text:\n- \"Updater\" runs \"C:\\Temp\\up.exe\" (installed 2026-12-01)") {
		t.Error("the same service on a new date is not covered")
	}
	if old.Covers("high", []string{`"Updater" runs "C:\Temp\up.exe"`, `"New" runs "C:\Temp\n.exe"`}, "2 services were installed", "") {
		t.Error("a second service is covered")
	}
	if !old.Covers("medium", nil, old.Title, old.Detail) || old.Covers("high", nil, old.Title, old.Detail+" more") || old.Covers("critical", nil, old.Title, old.Detail) {
		t.Error("the words of an old answer are not compared as they should be")
	}
}
