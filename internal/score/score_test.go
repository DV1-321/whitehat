package score

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"whitehat/internal/decide"
	"whitehat/internal/llm"
)

func TestRun(t *testing.T) {
	ds := []decide.Decision{}
	add := func(key, verdict string, steps ...decide.Step) {
		ds = append(ds, decide.Decision{ID: "0123456789abcdef", Key: key, Host: "h", Title: key, Verdict: verdict, Evidence: []string{key},
			Opinions: []decide.Opinion{{Model: "m", Steps: steps}}})
	}
	look := decide.Step{Lookup: "program-ports", Arg: "x", Result: "rows"}
	add("a", "expected", look)
	add("b", "unexpected", look)
	add("c", "unexpected", look, decide.Step{Lookup: "owner-decisions", Result: "answer=unexpected SECRET"})
	add("d", "expected", look)
	add("e", "expected") // nothing was looked up: no example
	add("f", "expected", decide.Step{Lookup: "owner-decisions", Result: "only the answer"})
	ex := decide.Examples(ds)
	if len(ex) != 4 {
		t.Fatalf("examples: %d", len(ex))
	}
	for _, e := range ex {
		if strings.Contains(e.User, "SECRET") || strings.Contains(e.User, "owner-decisions") {
			t.Error("an example shows the model the owner's answer")
		}
	}

	replies := map[string]string{
		"Title: a": `Sure: {"verdict": "expected", "why": "x"}`,
		"Title: b": `{"verdict": "expected"}`,      // the miss that matters
		"Title: c": `{"verdict": "probably fine"}`, // not one of the two words
		"Title: d": `{"verdict": "suspicious"}`,    // a false alarm
	}
	ask := func(_ context.Context, model string, turns []llm.Turn) (string, error) {
		if model == "down" {
			return "", errors.New("no answer")
		}
		for k, v := range replies {
			if strings.Contains(turns[1].Content, k) {
				return v, nil
			}
		}
		return "", nil
	}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	c := Run(context.Background(), ex, []string{"one", "down"}, ask, now, nil)
	if r := c.Rows[0]; r.Agree != 1 || r.Disagree != 2 || r.Missed != 1 || r.Alarms != 1 || r.Unusable != 1 {
		t.Errorf("one: %+v", r)
	}
	if r := c.Rows[1]; r.Unusable != 4 || r.Agree != 0 {
		t.Errorf("down: %+v", r)
	}
	text := c.Text()
	for _, want := range []string{"Scored on 4 of your own decisions", "That is few", "gave your answer: 1 of 4 (25%)", "called expected what you did not expect: 1"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	path, err := c.Save(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "rows") || !strings.Contains(string(b), `"missed": 1`) {
		t.Errorf("saved card: %s", b)
	}
}
