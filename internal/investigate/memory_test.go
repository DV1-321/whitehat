package investigate

import (
	"context"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
	"whitehat/internal/llm"
)

const key = "change/here/listeners"

// The owner's answer is kept with what a model looked up, shown to the next
// investigation, and compared with that investigation's opinion.
func TestOwnerDecisions(t *testing.T) {
	env := environment(t)
	ctx := context.Background()
	c, err := Load(env, key, now)
	if err != nil || len(c.Decisions) != 0 {
		t.Fatalf("load: %v", err)
	}
	if got := ownerDecisions(c, ""); !strings.Contains(got, "has not decided anything") {
		t.Errorf("no decisions: %s", got)
	}

	// Nothing but the two answers, and only for a finding that is there.
	if _, err := Decide(env, key, "fine", "", "", now); err == nil {
		t.Error("a third answer was taken")
	}
	if _, err := Decide(env, "change/gone/listeners", "expected", "", "", now); err == nil {
		t.Error("a decision about no finding was taken")
	}

	// A decision made before any investigation keeps no lookups.
	d, err := Decide(env, key, "unexpected", "never seen it", "", now)
	if err != nil || len(d.Opinions) != 0 || d.Host != "here" || d.Title == "" {
		t.Fatalf("decide: %+v %v", d, err)
	}

	// An investigation now carries that decision, and says when the model
	// thinks otherwise.
	c, _ = Load(env, key, now)
	ask, _ := script(`{"lookup": "owner-decisions"}`, `{"verdict": "expected", "why": "Port 7680 is held by svchost.exe."}`)
	rep := Run(ctx, c, "m1", false, ask, now)
	if rep.Owner == nil || rep.Owner.Verdict != "unexpected" || !rep.Owner.SameEvidence || len(rep.Steps) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	if res := rep.Steps[0].Result; !strings.Contains(res, "answer=unexpected") || !strings.Contains(res, "owner's words=never seen it") || !strings.Contains(res, "the same now as then") {
		t.Errorf("lookup: %s", res)
	}
	if text := rep.Text(); !strings.Contains(text, `you do not expect this ("never seen it")`) || !strings.Contains(text, "differs from yours") || strings.Contains(text, "evidence has changed") {
		t.Errorf("text: %s", text)
	}
	if _, err := rep.Save(env); err != nil {
		t.Fatal(err)
	}

	// A second model's investigation, a little later; and one with no lookup,
	// which does not count.
	ask, _ = script(`{"lookup": "port", "arg": "7680"}`, `{"verdict": "suspicious", "why": "Port 7680 is open."}`)
	rep2 := Run(ctx, c, "m2", false, ask, now.Add(time.Minute))
	rep2.Save(env)
	ask, _ = script()
	Run(ctx, c, "m3", false, ask, now.Add(2*time.Minute)).Save(env)
	if n := Newest(env, key); len(n) != 2 || n[0].Model != "m2" || n[1].Model != "m1" {
		t.Fatalf("newest: %+v", n)
	}
	if len(Newest(env, "banner/here")) != 0 {
		t.Error("another finding's investigations were returned")
	}

	// The next decision keeps both models' lookups, and the newest answer is
	// the one that counts.
	d, err = Decide(env, key, "expected", "it is Windows Update", "", now.Add(time.Hour))
	if err != nil || len(d.Opinions) != 2 || len(d.Opinions[0].Steps) != 1 || d.Opinions[0].Steps[0].Lookup != "port" {
		t.Fatalf("decide: %+v %v", d, err)
	}
	c, _ = Load(env, key, now)
	if o := c.owner(); o == nil || o.Verdict != "expected" || o.Note != "it is Windows Update" {
		t.Errorf("owner: %+v", o)
	}

	// A decision speaks only for the evidence it was given on.
	c.Finding.Evidence = []string{"something new"}
	rep = Run(ctx, c, "m1", false, func(context.Context, []llm.Turn) (string, error) { return "", context.Canceled }, now)
	if rep.Owner.SameEvidence || !strings.Contains(rep.Text(), "evidence has changed since") || strings.Contains(rep.Text(), "differs from yours") {
		t.Errorf("changed evidence: %s", rep.Text())
	}
	if got := ownerDecisions(c, ""); !strings.Contains(got, "CHANGED since then") {
		t.Errorf("lookup: %s", got)
	}

	// Another host's decisions are not shown.
	c.Decisions = append(c.Decisions, decide.Decision{Host: "elsewhere", Title: "private", Verdict: "expected"})
	if strings.Contains(ownerDecisions(c, ""), "private") {
		t.Error("a decision about another host was shown")
	}
}

func TestCompare(t *testing.T) {
	r := func(model, verdict, why string, fx *assess.Fix) *Report {
		return &Report{Model: model, Verdict: verdict, Why: why, Fix: fx}
	}
	for _, tc := range []struct {
		a, b *Report
		want string
	}{
		{r("a", "expected", "x", nil), r("b", "expected", "y", nil), "They agree"},
		{r("a", "expected", "x", nil), r("b", "suspicious", "y", nil), "They DISAGREE"},
		{r("a", "expected", "x", nil), r("b", "unsure", "", nil), "Only one gave an opinion"},
		{r("a", "unsure", "", nil), r("b", "unsure", "", nil), "Neither gave an opinion"},
	} {
		got := Compare(tc.a, tc.b)
		if !strings.Contains(got, tc.want) || !strings.Contains(got, "  a: ") || !strings.Contains(got, "  b: ") {
			t.Errorf("want %q in %s", tc.want, got)
		}
	}
	fx := &assess.Fix{Kind: "service-disable", Target: "Upd"}
	if !SameFix(r("a", "suspicious", "x", fx), r("b", "suspicious", "y", &assess.Fix{Kind: "service-disable", Target: "Upd"})) ||
		SameFix(r("a", "suspicious", "x", fx), r("b", "suspicious", "y", &assess.Fix{Kind: "service-disable", Target: "DoSvc"})) ||
		SameFix(r("a", "suspicious", "x", fx), r("b", "suspicious", "y", nil)) {
		t.Error("SameFix")
	}
}
