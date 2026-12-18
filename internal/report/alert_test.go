package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
)

func TestCompromise(t *testing.T) {
	f := func(key string, facts map[string]string) assess.Finding {
		return assess.Finding{Key: key, Host: strings.Split(key, "/")[1], Severity: "high", Title: key, Facts: facts}
	}
	findings := []assess.Finding{
		// a: malware that was not cleaned, and a cleared log: two signs.
		f("events/a/malware", map[string]string{"failed_actions": "1"}),
		f("events/a/log-cleared", nil),
		// b: one sign only.
		f("events/b/service-path", nil),
		// c: malware that the antivirus dealt with is not a sign; nor is a weakness.
		f("events/c/malware", map[string]string{"failed_actions": "0"}),
		f("windows/c/updates", nil),
		f("events/c/failed-logons", nil),
		// d: the same sign twice is still one sign.
		f("change/d/admins", nil),
		f("change/d/admins", nil),
	}
	likely, warning := Compromise(findings)
	if len(likely) != 1 || likely[0].Host != "a" || len(likely[0].Signs) != 2 {
		t.Errorf("likely = %+v", likely)
	}
	if len(warning) != 2 || warning[0].Host != "b" || warning[1].Host != "d" {
		t.Errorf("warning = %+v", warning)
	}

	// Contact with a botnet's command server is a likely compromise alone; an
	// address in a DROP range is one sign like the others.
	bad := []assess.Finding{
		f("badaddr/e/11.2.3.4", map[string]string{"list": "feodo"}),
		f("badaddr/g/33.1.0.9", map[string]string{"list": "drop"}),
		f("badaddr/h/2001:db8::9", map[string]string{"list": "drop6"}),
		f("events/h/log-cleared", nil),
	}
	likely, warning = Compromise(bad)
	if len(likely) != 2 || likely[0].Host != "e" || likely[0].Signs[0] != botnetSign || likely[1].Host != "h" || len(likely[1].Signs) != 2 {
		t.Errorf("likely with known attacker addresses = %+v", likely)
	}
	if len(warning) != 1 || warning[0].Host != "g" || warning[0].Signs[0] != dropSign {
		t.Errorf("warning with known attacker addresses = %+v", warning)
	}

	// The page shows the alert opened over the content, and still has no script.
	env := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	b, _ := json.Marshal(pastRun{Environment: "lab", At: now, Findings: findings})
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-01T1200Z-findings.json"), b, 0o640)
	page, err := DashboardHTML(env, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`<details class="alert" open>`, "Likely compromise", "an event log was cleared", "Warning signs", "b: a service was installed"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(string(page), "<script") || strings.Contains(string(page), "Emergency stop") {
		t.Error("the static page must have no script and no buttons")
	}
}
