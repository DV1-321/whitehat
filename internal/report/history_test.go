package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
)

func saveFindings(t *testing.T, env string, at time.Time, fs ...assess.Finding) {
	t.Helper()
	b, _ := json.Marshal(pastRun{Environment: "lab", At: at, Findings: fs})
	dir := filepath.Join(env, "reports")
	os.MkdirAll(dir, 0o750)
	if err := os.WriteFile(filepath.Join(dir, at.Format("2006-01-02T1504Z")+"-findings.json"), b, 0o640); err != nil {
		t.Fatal(err)
	}
}

// The history lists every assessment with what was new and resolved, what
// has been open longest, and the changes that left without an answer.
func TestHistory(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	if v := History(env, now); len(v.Runs) != 0 {
		t.Fatalf("runs in an empty folder: %+v", v.Runs)
	}
	change := func(key, since string, ev ...string) assess.Finding {
		return assess.Finding{Key: key, Host: "pc1", Category: "change", Severity: "medium", Title: "<b>" + key + "</b>", Evidence: ev, Facts: map[string]string{"since": since}}
	}
	old := assess.Finding{Key: "firewall/pc1", Host: "pc1", Severity: "high", Title: "Firewall off"}
	saveFindings(t, env, now.AddDate(0, 0, -9), old, change("change/pc1/admins", "2026-11-20", "e1"), change("change/pc1/users", "2026-11-20", "e2"))
	saveFindings(t, env, now.AddDate(0, 0, -5), old, change("change/pc1/listeners", "2026-11-25", "e3"))
	saveFindings(t, env, now.AddDate(0, 0, -1), old, change("change/pc1/listeners", "2026-11-25", "e3"), assess.Finding{Key: "new/x", Host: "pc1", Severity: "low", Title: "New"})
	os.WriteFile(filepath.Join(env, "reports", "broken-findings.json"), []byte("{"), 0o640)
	// The owner answered the new account, on the evidence it rested on.
	if _, err := decide.Add(env, decide.Decision{Key: "change/pc1/users", Host: "pc1", Verdict: "expected", Evidence: []string{"e2"}}, now.AddDate(0, 0, -8)); err != nil {
		t.Fatal(err)
	}
	// An answer on other evidence does not speak for the new administrator.
	if _, err := decide.Add(env, decide.Decision{Key: "change/pc1/admins", Host: "pc1", Verdict: "expected", Evidence: []string{"other"}}, now.AddDate(0, 0, -30)); err != nil {
		t.Fatal(err)
	}

	v := History(env, now)
	if len(v.Runs) != 3 || len(v.Unread) != 1 {
		t.Fatalf("runs %d, unread %v", len(v.Runs), v.Unread)
	}
	if r := v.Runs[0]; r.Open != 3 || r.New != 1 || r.Resolved != 0 || r.High != 1 || r.Report != "2026-12-03T1200Z-report.md" {
		t.Errorf("newest run: %+v", r)
	}
	if r := v.Runs[1]; r.New != 1 || r.Resolved != 2 {
		t.Errorf("middle run: %+v", r)
	}
	if !v.Runs[2].First {
		t.Errorf("the oldest run is not marked as the first: %+v", v.Runs[2])
	}
	if len(v.Oldest) != 3 || v.Oldest[0].Title != "Firewall off" || v.Oldest[0].Days != 9 {
		t.Errorf("oldest: %+v", v.Oldest)
	}
	// Only the administrator: the account was answered, the listener is still a finding.
	if len(v.Unanswered) != 1 || v.Unanswered[0].Key != "change/pc1/admins" {
		t.Fatalf("unanswered: %+v", v.Unanswered)
	}
	var b bytes.Buffer
	if err := WriteHistory(&b, v); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, want := range []string{"Changes that passed without your answer", "&lt;b&gt;change/pc1/admins&lt;/b&gt;", `href="/2026-12-03T1200Z-report.md"`, "Open the longest"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, "<b>change") || strings.Contains(page, "<script") {
		t.Error("the page carries markup from a finding, or a script")
	}
}

// The digest lists the ranked findings in their order, with the reason.
func TestDigestFixFirst(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	saveFindings(t, env, now.Add(-time.Hour),
		assess.Finding{Key: "a", Host: "pc1", Severity: "high", Title: "Second", Risk: &assess.Risk{Order: 2, EPSS: 0.4237, Reach: "lan"}},
		assess.Finding{Key: "b", Host: "pc2", Severity: "medium", Title: "First", Risk: &assess.Risk{Order: 1, Exploited: true}},
		assess.Finding{Key: "c", Host: "pc2", Severity: "low", Title: "Unranked"})
	paths, err := WriteDigest(env, "daily", now, false)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(paths[0])
	text := string(b)
	i, j := strings.Index(text, "| 1 | medium | pc2 | First | used in real attacks (CISA) |"), strings.Index(text, "| 2 | high | pc1 | Second | EPSS 0.424; the host listens on the local network |")
	if i < 0 || j < i {
		t.Errorf("the ranked table is wrong:\n%s", text)
	}
	if k := strings.Index(text, "## Fix first"); k < 0 || strings.Contains(text[k:strings.Index(text, "## What to do first")], "Unranked") {
		t.Errorf("an unranked finding is in the ranked table:\n%s", text)
	}
}
