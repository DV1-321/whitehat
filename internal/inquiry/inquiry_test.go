package inquiry

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 5, 8, 0, 0, 0, time.UTC)

func asked(n int) []Asked {
	var out []Asked
	for i := 0; i < n; i++ {
		out = append(out, Asked{Key: fmt.Sprintf("change/h%d/listeners", i), Title: fmt.Sprintf("h%d has 1 new listening port", i), Host: fmt.Sprintf("h%d", i), Severity: "high", Question: "Did you start it?"})
	}
	return out
}

func input(qs []Asked, inv time.Time) Input {
	in := Input{Questions: qs, Open: map[string]bool{}, Answered: map[string]bool{}, Inventory: map[string]time.Time{}}
	for _, q := range qs {
		in.Open[q.Key] = true
		in.Inventory[q.Host] = inv
	}
	return in
}

func TestLineOfInquiry(t *testing.T) {
	env := t.TempDir()
	looks := 0
	verdict, why := "unsure", ""
	look := func(l Line) *Look {
		looks++
		return &Look{At: t0, Inventory: t0, Model: "m", Verdict: verdict, Why: why,
			Steps: []Step{{Lookup: "port", Arg: "7680", Result: strings.Repeat("x", 2000)}}}
	}

	// Nothing to follow writes nothing.
	if r, err := Sync(env, input(nil, t0), look, t0); err != nil || r != (Result{}) || Load(env) != nil {
		t.Fatalf("empty: %+v %v", r, err)
	}
	// Seven questions: five lines are opened, and none is looked at, because
	// the briefing that asked them read the inventory there is.
	qs := asked(7)
	r, err := Sync(env, input(qs, t0), look, t0)
	if err != nil || r.Opened != MaxOpen || r.Looked != 0 || looks != 0 {
		t.Fatalf("open: %+v %v, %d looks", r, err, looks)
	}
	// The same inventory an hour later: nothing happens.
	if r, _ = Sync(env, input(qs, t0), look, t0.Add(time.Hour)); r != (Result{}) || looks != 0 {
		t.Errorf("same inventory: %+v", r)
	}
	// A newer inventory of every host: two looks a round, no more.
	inv := t0.Add(24 * time.Hour)
	r, _ = Sync(env, input(qs, inv), look, inv)
	if r.Looked != PerRound || looks != PerRound || r.Closed != 0 {
		t.Fatalf("looked: %+v", r)
	}
	lines := Load(env)
	if len(lines[0].Looks) != 1 || len(lines[0].Looks[0].Steps[0].Result) > maxResult+3 || !lines[0].Seen.Equal(inv) {
		t.Errorf("first line: %+v", lines[0])
	}
	if e := lines[0].Earlier(); !strings.Contains(e, "Look 1, on 2026-12-05") || !strings.Contains(e, "port 7680 ->") || !strings.Contains(e, "The opinion then: unsure") {
		t.Errorf("earlier: %s", e)
	}
	if lines[2].Earlier() != "" {
		t.Error("a line nobody looked at has something earlier")
	}
	// Without a model a round opens and closes, and looks at nothing.
	if r, _ = Sync(env, input(qs, inv), nil, inv.Add(time.Hour)); r.Looked != 0 {
		t.Errorf("no model: %+v", r)
	}
	// The next round takes the next two. An opinion that passed the evidence
	// check ends the line; "unsure", or one without an explanation, does not.
	verdict, why = "suspicious", "Port 7680 is new."
	r, _ = Sync(env, input(qs, inv), look, inv.Add(2*time.Hour))
	if r.Looked != 2 || r.Closed != 2 {
		t.Fatalf("suspicious: %+v", r)
	}
	verdict, why = "expected", ""
	r, _ = Sync(env, input(qs, inv), look, inv.Add(3*time.Hour))
	// The two questions that waited get the places of the two ended lines.
	if r.Looked != 1 || r.Closed != 0 || r.Opened != 2 {
		t.Fatalf("no explanation: %+v", r)
	}
	// A model that gives nothing leaves the line where it was.
	in := input(qs, inv.Add(48*time.Hour))
	before := Load(env)[0]
	if r, _ = Sync(env, in, func(Line) *Look { return nil }, inv.Add(49*time.Hour)); r.Looked != 0 || !Load(env)[0].Seen.Equal(before.Seen) {
		t.Errorf("nothing usable: %+v", r)
	}
	// The owner answers one, another finding is gone: both lines end. An
	// ended line is not opened again for the same finding.
	in.Answered[qs[0].Key] = true
	delete(in.Open, qs[1].Key)
	r, _ = Sync(env, in, nil, inv.Add(50*time.Hour))
	if r.Closed != 2 || r.Opened != 0 {
		t.Fatalf("answered and gone: %+v", r)
	}
	out := map[string]string{}
	open := 0
	for _, l := range Load(env) {
		out[l.Key] = l.Outcome
		if l.Open() {
			open++
		}
	}
	if out[qs[0].Key] != "answered" || out[qs[1].Key] != "gone" || out[qs[2].Key] != "suspicious" || open != 3 || len(out) != 7 {
		t.Errorf("outcomes: %v, %d open", out, open)
	}
	// After two weeks an open line ends unsettled; a month after it ended a
	// line is dropped.
	in = input(qs[4:], inv)
	r, _ = Sync(env, in, nil, t0.Add(MaxAge+72*time.Hour))
	if r.Closed != 3 {
		t.Errorf("too old: %+v", r)
	}
	for _, l := range Load(env) {
		if l.Open() {
			t.Errorf("still open: %+v", l)
		}
		if txt := l.Text(); !strings.Contains(txt, "Ended ") || !strings.Contains(txt, "changes nothing") {
			t.Errorf("text: %s", txt)
		}
	}
	Sync(env, Input{}, nil, t0.Add(MaxAge+72*time.Hour+kept+time.Hour))
	if n := len(Load(env)); n != 0 {
		t.Errorf("%d lines kept past a month", n)
	}
}

// A line ends after MaxLooks looks, whatever the model says.
func TestLooksAreBounded(t *testing.T) {
	env := t.TempDir()
	qs := asked(1)
	Sync(env, input(qs, t0), nil, t0)
	n := 0
	for day := 1; day <= 10; day++ {
		at := t0.Add(time.Duration(day) * 24 * time.Hour)
		Sync(env, input(qs, at), func(Line) *Look { n++; return &Look{At: at, Inventory: at, Verdict: "unsure"} }, at)
	}
	l := Load(env)[0]
	if n != MaxLooks || l.Outcome != "unsettled" || len(l.Looks) != MaxLooks {
		t.Errorf("%d looks, %+v", n, l)
	}
}
