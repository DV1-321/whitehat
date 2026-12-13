package brief_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/brief"
	"whitehat/internal/decide"
	"whitehat/internal/investigate"
	"whitehat/internal/llm"
	"whitehat/internal/report"
	"whitehat/internal/snapshot"
)

var now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

const hostile = `<script>alert(1)</script>`

func finding(key, sev, title string, ev ...string) assess.Finding {
	host := "here"
	if strings.HasPrefix(key, "env/") {
		host = ""
	}
	return assess.Finding{Key: key, Host: host, Severity: sev, Category: "exposure", Title: title,
		Detail: "- 7680/tcp on 0.0.0.0 (process svchost.exe)", Recommendation: "Check it.", Evidence: ev}
}

func environment(t *testing.T) string {
	t.Helper()
	env := t.TempDir()
	charter := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n# Charter\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| here | windows | high |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n"
	if err := os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(charter), 0o640); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	old := []assess.Finding{finding("svc/here/old", "high", "an old service", "a")}
	cur := append([]assess.Finding{
		finding("change/here/listeners", "medium", "here has 1 new listening port "+hostile, "7680"),
		finding("svc/here/answered", "critical", "answered already", "b"),
		finding("banner/here", "info", "a note"),
		finding("env/feeds", "high", "about no host"),
		finding("svc/here/low", "low", "a low one", "c"),
	}, old...)
	for name, fs := range map[string][]assess.Finding{"2026-12-01T1200Z": old, "2026-12-02T1100Z": cur} {
		at, _ := time.Parse("2006-01-02T1504Z", name)
		b, _ := json.Marshal(map[string]any{"environment": "lab", "generated_at": at, "findings": fs})
		os.WriteFile(filepath.Join(env, "reports", name+"-findings.json"), b, 0o640)
	}
	s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: "here", Platform: "windows", CollectedAt: now.Add(-2 * time.Hour), Tables: map[string]snapshot.Table{}}
	s.Tables["listening_ports"] = snapshot.Table{Source: "osquery", Rows: []map[string]string{
		{"port": "7680", "protocol": "6", "address": "0.0.0.0", "process": "svchost.exe", "process_path": `C:\Windows\System32\svchost.exe`}}}
	if err := s.Save(filepath.Join(env, "inventory", "here-"+s.CollectedAt.Format("20060102T150405Z")+".json")); err != nil {
		t.Fatal(err)
	}
	return env
}

// model answers every investigation with one lookup and then the verdict.
func model(name, verdict string, calls *int) brief.Model {
	return brief.Model{Name: name, Ask: func(_ context.Context, turns []llm.Turn) (string, error) {
		*calls++
		if strings.Contains(turns[len(turns)-1].Content, "RESULT-") {
			return `{"verdict": "` + verdict + `", "why": "Port 7680 is held by svchost.exe."}`, nil
		}
		return `{"lookup": "port", "arg": "7680"}`, nil
	}}
}

func TestBriefing(t *testing.T) {
	env := environment(t)
	ctx := context.Background()
	clock := func() time.Time { return now }
	if _, err := investigate.Decide(env, "svc/here/answered", "unexpected", "not mine", "", now); err != nil {
		t.Fatal(err)
	}
	open, isNew, at, err := report.Open(env, now)
	if err != nil || len(open) != 6 || !isNew["change/here/listeners"] || isNew["svc/here/old"] || at.Hour() != 11 {
		t.Fatalf("open: %d %v %v %v", len(open), isNew, at, err)
	}
	decisions, _ := decide.Load(env)

	// What is due: findings about a host, above info, not answered by the
	// owner. New ones first, then by severity.
	due, answered := brief.Due(open, isNew, decisions, nil)
	if answered != 1 || len(due) != 3 || due[0].Key != "change/here/listeners" || due[1].Key != "svc/here/low" || due[2].Key != "svc/here/old" {
		t.Fatalf("due: %+v, answered %d", due, answered)
	}

	// A model that is not there: nothing is recorded as briefed.
	gone := brief.Model{Name: "gone", Ask: func(context.Context, []llm.Turn) (string, error) { return "", errors.New("connection refused") }}
	b := brief.Run(ctx, env, due, isNew, []brief.Model{gone}, 5, clock)
	if len(b.Items) != 0 || b.Waiting != 3 || !strings.Contains(b.Stopped, "Check that Ollama is running") {
		t.Fatalf("no model: %+v", b)
	}
	// A model that is there but answers in no form whitehat can use: the
	// briefing stops, and does not send the owner to look at Ollama.
	babble := brief.Model{Name: "small", Ask: func(context.Context, []llm.Turn) (string, error) { return "This all looks fine to me.", nil }}
	b = brief.Run(ctx, env, due, isNew, []brief.Model{babble}, 5, clock)
	if len(b.Items) != 0 || b.Waiting != 3 || !strings.Contains(b.Stopped, "The model answered") || strings.Contains(b.Stopped, "Check that Ollama") {
		t.Fatalf("a model that babbles: %+v", b)
	}

	// Two models that disagree, and room for two findings only.
	calls := 0
	models := []brief.Model{model("m1", "expected", &calls), model("m2", "suspicious", &calls)}
	b = brief.Run(ctx, env, due, isNew, models, 2, clock)
	b.Assessment, b.Answered = at, answered
	if len(b.Items) != 2 || b.Waiting != 1 || calls != 8 || b.Items[0].Group != "look" || !b.Items[0].New || len(b.Items[0].Opinions) != 2 {
		t.Fatalf("briefing: %+v (calls %d)", b, calls)
	}
	text := b.Text()
	for _, want := range []string{"LOOK AT THESE FIRST", "m1: probably expected. Port 7680", "m2: suspicious", "DISAGREE", "1 more waits", "1 finding you have already answered was left out", "every finding stays open"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	if _, err := b.Save(env); err != nil {
		t.Fatal(err)
	}
	// Each investigation was kept, and none could name a fix.
	recs, _ := filepath.Glob(filepath.Join(env, investigate.Dir, "*.json"))
	if len(recs) != 4 {
		t.Errorf("%d investigations kept", len(recs))
	}
	for _, r := range investigate.Newest(env, "change/here/listeners") {
		if r.Fix != nil || r.Pair == "" {
			t.Errorf("record: %+v", r)
		}
	}

	// What was briefed is not due again; a change of evidence makes it due.
	due, _ = brief.Due(open, isNew, decisions, brief.Load(env))
	if len(due) != 1 || due[0].Key != "svc/here/old" {
		t.Fatalf("due after the briefing: %+v", due)
	}
	for i := range open {
		if open[i].Key == "change/here/listeners" {
			open[i].Evidence = []string{"7680", "9999"}
		}
	}
	if due, _ = brief.Due(open, isNew, decisions, brief.Load(env)); len(due) != 2 {
		t.Errorf("due after new evidence: %+v", due)
	}

	// The page shows the newest briefing, escaped, and says nothing changed.
	page, err := report.DashboardHTML(env, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{"<h2>Briefing</h2>", "Look at these first", "m2:</span> suspicious", "every finding stays open"} {
		if !strings.Contains(html, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(html, hostile) || strings.Contains(html, "An assessment has run since") {
		t.Error("the page shows unescaped text from a host, or calls a current briefing old")
	}

	// Time that runs out stops the briefing and says so.
	done, cancel := context.WithCancel(ctx)
	cancel()
	if b = brief.Run(done, env, due, isNew, models, 5, clock); len(b.Items) != 0 || b.Waiting != 2 || b.Stopped == "" {
		t.Errorf("stopped: %+v", b)
	}

	// One model alone saying "expected" about a high finding carries a caution.
	one := brief.Item{Severity: "high", Group: "expected", Opinions: []brief.Opinion{{Model: "m1", Verdict: "expected", Why: "x"}}, Fixable: true}
	if n := one.Note(); !strings.Contains(n, "Treat it as open") || !strings.Contains(n, "built-in fix") {
		t.Errorf("note: %s", n)
	}
}
