package progress

import (
	"testing"
	"time"
)

func TestTracker(t *testing.T) {
	env := t.TempDir()
	if _, ok := Load(env); ok {
		t.Fatal("a note without a fix")
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	// The page writes the note; the fix takes it up by the finding's key.
	Save(env, Note{Title: "odd", Host: "h", Key: "k", Steps: []string{Approve, Fix, Check}, Started: now, Updated: now, Act: "click"})
	tr := Open(env, "other title", "h", "k", []string{Fix, Check})
	if tr.n.Title != "odd" || len(tr.n.Steps) != 3 {
		t.Fatalf("the page's note was not taken up: %+v", tr.n)
	}
	tr.At(Fix, "fixing")
	n, _ := Load(env)
	if n.Step != 1 || n.Act != "" || n.Doing != "fixing" {
		t.Errorf("at: %+v", n)
	}
	tr.Item(1, 2, "second")
	if n, _ := Load(env); n.Percent() != 58 { // (1 + 0.75) / 3
		t.Errorf("percent %d", n.Percent())
	}
	tr.End(Part, "still there")
	tr.At(Check, "late") // after the end: changes nothing
	tr.End(Fixed, "twice")
	n, _ = Load(env)
	if n.Outcome != Part || n.Step != 1 || n.Percent() != 100 || !tr.Ended() || n.Running(n.Ended) {
		t.Errorf("end: %+v", n)
	}
	if !n.Shows(n.Ended.Add(Shown-time.Second)) || n.Shows(n.Ended.Add(Shown)) {
		t.Error("an ended note is shown for Shown")
	}
	// A fix from a terminal, with no note: one of its own. Another key: also.
	tr = Open(env, "new", "h", "other", []string{Fix, Check})
	if tr.n.Title != "new" || tr.n.Step != 0 || !tr.n.Ended.IsZero() {
		t.Errorf("own note: %+v", tr.n)
	}
	// Fail ends the page's note when the fix broke off early.
	Fail(env, "broke")
	if n, _ := Load(env); n.Outcome != Failed || n.Result != "broke" {
		t.Errorf("fail: %+v", n)
	}
	for range 2 { // the second time there is nothing left to remove
		if Clear(env) != nil {
			t.Error("clear")
		}
	}
	var none *Tracker // a fix without -progress
	none.At(Fix, "x")
	none.Log("x")
	none.End(Fixed, "x")
}

func TestPercentBounds(t *testing.T) {
	now := time.Now()
	n := Note{Steps: []string{Approve, Fix, Check}, Started: now, Updated: now}
	if p := n.Percent(); p != 16 {
		t.Errorf("first step: %d", p)
	}
	n.Step, n.Part, n.Parts = 2, 9, 10
	if p := n.Percent(); p != 95 {
		t.Errorf("near the end, never full before it ends: %d", p)
	}
	if !n.Running(now) || n.Stopped(now) || !n.Stopped(now.Add(Stale)) {
		t.Error("running and stopped")
	}
}
