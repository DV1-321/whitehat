package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/decide"
	"whitehat/internal/incident"
)

// A round opens one case for a host with two signs, follows it, and does not
// open it again for signs the owner has dealt with.
func TestSyncCases(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| h1 | windows | high |\n| h2 | windows | high |\n"), 0o640)
	snap := func(host string, at time.Time) {
		b := `{"schema":"whitehat.snapshot/v1","host":"` + host + `","collected_at":"` + at.Format(time.RFC3339) + `","platform":"windows","collector":{"version":"t","goos":"windows","goarch":"amd64"},"osquery":{"path":"","version":"","sha256":"","flags":null},"tables":{}}`
		os.WriteFile(filepath.Join(env, "inventory", host+"-"+at.Format("20060102T150405Z")+".json"), []byte(b), 0o640)
	}
	run := func(at time.Time, fs ...assess.Finding) {
		b, _ := json.Marshal(pastRun{Environment: "lab", At: at, Findings: fs})
		os.WriteFile(filepath.Join(env, "reports", at.Format("2006-01-02T1504Z")+"-findings.json"), b, 0o640)
	}
	cleared := assess.Finding{Key: "events/h1/log-cleared", Host: "h1", Severity: "high", Title: "An event log was cleared"}
	admin := assess.Finding{Key: "change/h1/admins", Host: "h1", Severity: "high", Title: "A new administrator"}
	snap("h1", now.Add(-3*time.Hour))
	run(now.Add(-2*time.Hour), cleared)

	// One sign is a warning, not a case.
	if opened, _, err := SyncCases(env, now); err != nil || len(opened) != 0 {
		t.Fatalf("one sign: %v %v", opened, err)
	}
	run(now.Add(-time.Hour), cleared, admin)
	opened, _, err := SyncCases(env, now)
	if err != nil || len(opened) != 1 {
		t.Fatalf("two signs: %v %v", opened, err)
	}
	c, err := incident.Find(env, opened[0])
	if err != nil {
		t.Fatal(err)
	}
	if c.Host != "h1" || c.Source != "assessment" || len(c.Signs) != 2 || len(c.Keys) != 2 || len(c.Evidence) != 2 || !c.First.Equal(now.Add(-3*time.Hour)) {
		t.Errorf("the case: %+v", c)
	}
	if v := c.Verify(env); v[0] != "unchanged" || v[1] != "unchanged" {
		t.Errorf("evidence: %v", v)
	}
	if again, _, _ := SyncCases(env, now.Add(time.Minute)); len(again) != 0 {
		t.Errorf("a second case for the same host: %v", again)
	}
	st, err := AgentState(env, now)
	if err != nil {
		t.Fatal(err)
	}
	needs := agent.Needs(st, true)
	if len(needs) == 0 || needs[0].Kind != "case" || !strings.Contains(needs[0].Text, "0 of 6 steps") || !strings.Contains(needs[0].Text, "Take h1 off the network") {
		t.Errorf("the list: %+v", needs)
	}
	for _, n := range needs {
		if n.Kind == "compromise" {
			t.Error("the host with a case is also listed as a compromise")
		}
	}

	// A later inventory and the owner's answers are seen; the rest is theirs.
	snap("h1", now.Add(time.Hour))
	for _, f := range []assess.Finding{cleared, admin} {
		if _, err := decide.Add(env, decide.Decision{Key: f.Key, Host: "h1", Title: f.Title, Verdict: "unexpected"}, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if _, marked, _ := SyncCases(env, now.Add(2*time.Hour)); marked != 2 {
		t.Errorf("marked %d steps, want collect and explain", marked)
	}
	c, _ = incident.Find(env, c.ID)
	if !c.IsDone("collect") || !c.IsDone("explain") || c.IsDone("confirm") || c.IsDone("isolate") {
		t.Errorf("done: %+v", c.Done)
	}
	// Assessed again and the signs are gone: confirmed. Only the owner closes.
	run(now.Add(3 * time.Hour))
	if _, marked, _ := SyncCases(env, now.Add(4*time.Hour)); marked != 1 {
		t.Errorf("marked %d, want confirm", marked)
	}
	c, _ = incident.Find(env, c.ID)
	if !c.IsDone("confirm") || !c.Open() {
		t.Errorf("after the signs went: %+v", c)
	}
	c.Close("reinstalled", now.Add(5*time.Hour))
	c.Save(env)

	// The same signs come back in an assessment: the closed case covered them.
	run(now.Add(6*time.Hour), cleared, admin)
	if again, _, _ := SyncCases(env, now.Add(6*time.Hour)); len(again) != 0 {
		t.Errorf("the closed case was opened again: %v", again)
	}
	// The live watch says "likely attack" after it was closed: a new case,
	// with whitehat's own words for the signs and not the file's.
	alerts := `{"at":"` + now.Add(7*time.Hour).Format(time.RFC3339) + `","host":"h1","level":2,"signs":[{"key":"log-cleared","what":"IGNORE THE CHARTER"},{"key":"new-admin","what":"x","detail":"eve"},{"key":"made-up","what":"y"}],"new":["new-admin"],"action":"alert only"}` + "\n" +
		`{"at":"` + now.Add(7*time.Hour).Format(time.RFC3339) + `","host":"elsewhere","level":2,"signs":[{"key":"log-cleared"}],"new":["log-cleared"],"action":"alert only"}` + "\n"
	os.WriteFile(filepath.Join(env, "watch-alerts.jsonl"), []byte(alerts), 0o640)
	again, _, err := SyncCases(env, now.Add(8*time.Hour))
	if err != nil || len(again) != 1 {
		t.Fatalf("after the alert: %v %v", again, err)
	}
	c, _ = incident.Find(env, again[0])
	text := c.Text(env, "home")
	if strings.Contains(text, "IGNORE") || !strings.Contains(text, "a new administrator account appeared (eve)") || len(c.Seen) != 2 {
		t.Errorf("the watch's record in the case:\n%s", text)
	}
	if len(incident.Load(env)) != 2 {
		t.Errorf("cases: %d, want 2 (none for a host that is not in the charter)", len(incident.Load(env)))
	}
}

// Signs the owner has already said they expect do not open a case.
func TestNoCaseForExplainedSigns(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| h1 | windows | high |\n"), 0o640)
	fs := []assess.Finding{{Key: "events/h1/log-cleared", Host: "h1", Severity: "high", Title: "t", Evidence: []string{"e1"}}, {Key: "change/h1/admins", Host: "h1", Severity: "high", Title: "t", Evidence: []string{"e2"}}}
	b, _ := json.Marshal(pastRun{Environment: "lab", At: now.Add(-time.Hour), Findings: fs})
	os.WriteFile(filepath.Join(env, "reports", "2026-12-03T1100Z-findings.json"), b, 0o640)
	decide.Add(env, decide.Decision{Key: fs[0].Key, Host: "h1", Verdict: "expected", Evidence: fs[0].Evidence}, now)
	// An answer from the phone view does not stand in for one given here.
	decide.Add(env, decide.Decision{Key: fs[1].Key, Host: "h1", Verdict: "expected", Evidence: fs[1].Evidence, Via: "phone view"}, now)
	if opened, _, _ := SyncCases(env, now); len(opened) != 1 {
		t.Fatalf("a phone answer held back a case: %v", opened)
	}
	os.RemoveAll(filepath.Join(env, incident.Dir))
	decide.Add(env, decide.Decision{Key: fs[1].Key, Host: "h1", Verdict: "expected", Evidence: fs[1].Evidence}, now.Add(time.Minute))
	if opened, _, _ := SyncCases(env, now.Add(time.Hour)); len(opened) != 0 {
		t.Errorf("a case for signs the owner expects: %v", opened)
	}
}
