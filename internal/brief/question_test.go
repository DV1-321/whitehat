package brief_test

import (
	"strings"
	"testing"

	"whitehat/internal/assess"
	"whitehat/internal/brief"
	"whitehat/internal/decide"
)

func item(key string, ev []string, ops ...brief.Opinion) brief.Item {
	return brief.Item{Key: key, Host: "here", Evidence: ev, Opinions: ops}
}

func op(model, verdict, why string) brief.Opinion {
	return brief.Opinion{Model: model, Verdict: verdict, Why: why}
}

func TestQuestions(t *testing.T) {
	open := []assess.Finding{
		finding("change/here/listeners", "medium", "a new port", "7680"),
		finding("change/here/admins", "critical", "a new administrator", "bob"),
		finding("tunnel/here/job1", "high", "a tunnel", "t"),
		finding("svc/here/agreed", "high", "agreed on", "a"),
		finding("svc/here/alone", "low", "one model only", "b"),
		finding("svc/here/answered", "high", "answered", "c"),
		finding("svc/here/moved", "high", "other evidence now", "new"),
		finding("svc/here/never", "high", "never briefed", "d"),
	}
	old := brief.Briefing{Items: []brief.Item{
		// Replaced by the later briefing below, where the models agree.
		item("svc/here/agreed", []string{"a"}, op("m1", "expected", "x"), op("m2", "suspicious", "y")),
	}}
	later := brief.Briefing{Items: []brief.Item{
		item("change/here/listeners", []string{"7680"}, op("m1", "expected", "x"), op("m2", "suspicious", "y")),
		item("change/here/admins", []string{"bob"}, op("m1", "unsure", "x")),
		item("tunnel/here/job1", []string{"t"}, op("m1", "expected", "x"), op("m2", "expected", "")),
		item("svc/here/agreed", []string{"a"}, op("m1", "suspicious", "x"), op("m2", "suspicious", "y")),
		item("svc/here/alone", []string{"b"}, op("m1", "", "")),
		item("svc/here/answered", []string{"c"}, op("m1", "unsure", "x")),
		item("svc/here/moved", []string{"old"}, op("m1", "unsure", "x")),
		item("svc/here/gone", []string{"e"}, op("m1", "unsure", "x")),
	}}
	decisions := []decide.Decision{
		{Key: "svc/here/answered", Evidence: []string{"c"}, Verdict: "expected"},
		{Key: "change/here/admins", Evidence: []string{"alice"}, Verdict: "expected"}, // on other evidence: still asked
	}

	qs, more := brief.Questions(open, decisions, []brief.Briefing{old, later}, 0)
	if more != 0 || len(qs) != 4 {
		t.Fatalf("questions: %+v", qs)
	}
	want := []struct{ key, ask, why string }{
		{"change/here/admins", "Did you give this account administrator rights on here yourself?", "The model was not sure: m1 says not sure."},
		{"tunnel/here/job1", "Did you set up this remote access on here yourself?", "Only one model gave an opinion that could be used: m1 says probably expected, m2 says no opinion that could be used."},
		{"change/here/listeners", "Did you install or start the program that now listens on here?", "The models disagree: m1 says probably expected, m2 says suspicious."},
		{"svc/here/alone", "Is this how you mean here to be?", "No model gave an opinion that could be used: m1 says no opinion that could be used."},
	}
	for i, w := range want {
		if q := qs[i]; q.Key != w.key || q.Ask != w.ask || q.Why != w.why {
			t.Errorf("question %d: %+v", i, q)
		}
	}
	// No text of a host or a model is in a question's own words.
	for _, q := range qs {
		if strings.Contains(q.Ask, q.Title) {
			t.Errorf("the question repeats the finding's title: %s", q.Ask)
		}
	}
	if qs, more = brief.Questions(open, decisions, []brief.Briefing{old, later}, 1); len(qs) != 1 || more != 3 || qs[0].Severity != "critical" {
		t.Errorf("capped: %+v, %d more", qs, more)
	}
	if qs, _ = brief.Questions(open, nil, nil, 0); len(qs) != 0 {
		t.Errorf("questions without a briefing: %+v", qs)
	}
}
