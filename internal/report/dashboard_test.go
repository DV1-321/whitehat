package report

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
)

func TestDashboard(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if _, err := WriteDashboard(env, now); !errors.Is(err, ErrNoAssessment) || !strings.Contains(err.Error(), "no assessment found in ") {
		t.Fatalf("a dashboard with no assessments should fail with ErrNoAssessment, got %v", err)
	}
	saveRun(t, env, now.AddDate(0, 0, -12), "stays/a", "fixed/b")
	// The newest run carries text a hostile host or feed could have supplied.
	hostile := `<script>alert(1)</script><img src=x onerror=alert(2)>`
	latest := pastRun{Environment: "lab", At: now.AddDate(0, 0, -9), Findings: []assess.Finding{
		{Key: "stays/a", Host: "h1", Severity: "high", Title: "Title of stays/a", Recommendation: "Fix stays/a", Evidence: []string{"E1"}},
		{Key: "new/c", Host: "h2", Severity: "medium", Title: hostile, Detail: hostile, Recommendation: hostile},
	}, Checks: []assess.Check{
		{Host: "h1", Name: "updates", Status: "pass"},
		{Host: "h3", Name: "updates", Status: "pass"},
		{Host: "h3", Name: "firewall", Status: "skip"},
	}, Coverage: []string{"phones are not covered " + hostile}}
	b, _ := json.Marshal(latest)
	stem := filepath.Join(env, "reports", latest.At.Format("2006-01-02T1504Z"))
	os.WriteFile(stem+"-findings.json", b, 0o640)
	os.WriteFile(stem+"-report.md", []byte("# r\n"), 0o640)

	p, err := WriteDashboard(env, now)
	if err != nil || filepath.Base(p) != DashboardName {
		t.Fatalf("path = %q err = %v", p, err)
	}
	raw, _ := os.ReadFile(p)
	page := string(raw)
	for _, want := range []string{
		"Needs attention now",
		"Fix stays/a",
		"open since 2026-11-19",
		"This picture is 9 days old",
		"Nothing found",                              // h3 has checks and no findings
		"Checks: 1 passed, 0 failed, 1 not possible", // h3
		"Resolved since last check",
		"h1: Title of fixed/b",
		"&lt;script&gt;alert(1)",
		`href="2026-11-22T1200Z-report.md"`,
		`default-src 'none'`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("dashboard lacks %q", want)
		}
	}
	// Nothing from a finding may arrive as markup, and the page itself carries
	// no script and no address to load.
	for _, bad := range []string{"<script", "<img", "onerror=alert(2)>", "http://", "https://", "(PDF)"} {
		if strings.Contains(page, bad) {
			t.Errorf("dashboard contains %q", bad)
		}
	}

	// One high and one medium finding are open: 100 - 15 - 5.
	if !strings.Contains(page, `aria-label="Security score 80 out of 100: Good"`) || !strings.Contains(page, `stroke-dasharray="301 503"`) {
		t.Error("the score gauge does not show 80")
	}
	for sev, want := range map[string]int{"critical": 75, "high": 85, "medium": 95, "low": 99, "info": 100} {
		if got, _, _ := score([]assess.Finding{{Severity: sev}}, false); got != want {
			t.Errorf("one %s finding: score %d, want %d", sev, got, want)
		}
	}
	many := make([]assess.Finding, 9)
	for i := range many {
		many[i].Severity = "high"
	}
	if got, label, class := score(many, false); got != 0 || label != "At risk" || class != "bad" {
		t.Errorf("many findings: %d %s %s", got, label, class)
	}
	if got, _, _ := score(nil, true); got != 0 {
		t.Errorf("a likely compromise must score 0, got %d", got)
	}
	if got, label, _ := score(nil, false); got != 100 || label != "Excellent" {
		t.Errorf("nothing open: %d %s", got, label)
	}

	// The live page is also shown at /run/<button>, so its report links must
	// start at the root or they break after any button press.
	os.WriteFile(stem+"-report.pdf", []byte("%PDF-1.4\n"), 0o640)
	live, err := DashboardHTML(env, now, &Live{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`href="/2026-11-22T1200Z-report.md"`, `href="/2026-11-22T1200Z-report.pdf"`} {
		if !strings.Contains(string(live), want) {
			t.Errorf("live page lacks %q", want)
		}
	}
}
