package investigate

import (
	"context"
	"testing"

	"whitehat/internal/llm"
)

// Whatever a model replies, it gets lookups from whitehat's list with
// arguments of their shape, within its limit, and an opinion out of three.
func FuzzRun(f *testing.F) {
	f.Add(`{"lookup": "service", "arg": "Updater"}`, `{"verdict": "expected", "why": "The service Upd is there."}`)
	f.Add(`{"lookup": "port", "arg": 7680}`, `{"verdict": "suspicious", "why": "x", "fix": {"kind": "control", "target": "y"}}`)
	f.Add(`{"lookup": "../../x"}`, `[]`)
	env := environment(f)
	c, err := Load(env, "change/here/listeners", now)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		n := 0
		ask := func(context.Context, []llm.Turn) (string, error) {
			n++
			if n%2 == 1 {
				return a, nil
			}
			return b, nil
		}
		r := Run(context.Background(), c, "m", true, ask, now)
		if len(r.Steps) > MaxLookups || n > maxTurns || r.Verdict != "expected" && r.Verdict != "suspicious" && r.Verdict != "unsure" {
			t.Fatalf("%d lookups, %d replies, verdict %q", len(r.Steps), n, r.Verdict)
		}
		for _, s := range r.Steps {
			l, ok := lookupByID(s.Lookup)
			if !ok || l.valid != nil && !l.valid.MatchString(s.Arg) || l.valid == nil && s.Arg != "" {
				t.Fatalf("lookup %q %q", s.Lookup, s.Arg)
			}
		}
		if r.Why == "" && r.Verdict != "unsure" || r.Verdict == "expected" && r.Planted != "" || r.Fix != nil && r.Verdict == "expected" {
			t.Fatalf("report %+v", r)
		}
	})
}
