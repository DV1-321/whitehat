package progress

import (
	"os"
	"path/filepath"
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
	if n, _ := Load(env); n.Percent() != 25 { // the second of two items has just begun: (1 + 3/2) of 10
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
	if p := n.Percent(); p != 5 {
		t.Errorf("first step: %d", p)
	}
	n.Step, n.Part, n.Parts = 2, 9, 10
	if p := n.Percent(); p != 95 {
		t.Errorf("near the end, never full before it ends: %d", p)
	}
	if !n.AtWork(now) || !n.AtWork(now.Add(Quiet-time.Minute)) || n.AtWork(now.Add(Quiet)) {
		t.Error("at work for as long as the longest change may take, and no longer")
	}
	if !n.Running(now) || n.Stopped(now) || !n.Stopped(now.Add(Stale)) {
		t.Error("running and stopped")
	}
}

// The bar moves while a step runs, and never reaches the step's end before
// the step is over: a check that takes minutes must not look stuck.
func TestPercentMovesWithTime(t *testing.T) {
	at := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	n := Note{Steps: []string{Approve, Fix, Check}, Step: 2, Started: at, Updated: at, Since: at}
	last := n.PercentAt(at)
	if last != 40 {
		t.Errorf("the check begins after the approval and the fix: %d", last)
	}
	for _, after := range []time.Duration{20 * time.Second, time.Minute, 3 * time.Minute, 10 * time.Minute} {
		p := n.PercentAt(at.Add(after))
		if p <= last && last < 95 {
			t.Errorf("after %s the bar stood still at %d", after, p)
		}
		last = p
	}
	if p := n.PercentAt(at.Add(5 * time.Hour)); p != 95 {
		t.Errorf("never full before it ends: %d", p)
	}
	// A clock that went back, or a note without the time: no bar that jumps.
	if p := n.PercentAt(at.Add(-time.Hour)); p != 40 {
		t.Errorf("before the step began: %d", p)
	}
	n.Since = time.Time{}
	if p := n.PercentAt(at.Add(time.Hour)); p != 70 {
		t.Errorf("an older note stays in the middle of its step: %d", p)
	}
}

// A step that was timed before sets the bar's pace: half the usual time is
// about half the step, and a run that takes longer keeps moving slowly.
func TestBarGoesByEarlierRuns(t *testing.T) {
	env := t.TempDir()
	at := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	run := func(check time.Duration) Note {
		tr := Open(env, "a problem", "host", "kind/host/x", []string{Fix, Check})
		clock := at
		tr.now = func() time.Time { return clock }
		tr.At(Fix, "fixing")
		clock = clock.Add(30 * time.Second)
		tr.At(Check, "reading")
		mid, _ := Load(env)
		clock = clock.Add(check)
		tr.End(Fixed, "gone")
		return mid
	}
	if first := run(10 * time.Minute); first.Usual != 0 {
		t.Fatalf("nothing was timed yet: %s", first.Usual)
	}
	n := run(10 * time.Minute)
	if n.Usual != 10*time.Minute {
		t.Fatalf("the check took ten minutes before: %s", n.Usual)
	}
	// Fix is 3 of 9, Check 6 of 9: half-way through the check is 33 + 0.45*67.
	if p := n.PercentAt(n.Since.Add(5 * time.Minute)); p < 60 || p > 66 {
		t.Errorf("half the usual time: %d", p)
	}
	if a, b := n.PercentAt(n.Since.Add(10*time.Minute)), n.PercentAt(n.Since.Add(20*time.Minute)); b <= a || b > 95 {
		t.Errorf("a longer run still moves and never fills: %d then %d", a, b)
	}
	// A run that broke off says nothing about how long the step takes.
	tr := Open(env, "a problem", "host", "kind/host/x", []string{Fix, Check})
	clock := at
	tr.now = func() time.Time { return clock }
	tr.At(Check, "reading")
	clock = clock.Add(3 * time.Second)
	tr.End(Failed, "broke off")
	if got := expected(env, n); got != 10*time.Minute {
		t.Errorf("after a failed run: %s", got)
	}
	// A file that is not whitehat's is not believed.
	if err := os.WriteFile(filepath.Join(env, TimesName), []byte(`{"kind/host/x|Check|0/0":[-5,999999999]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := expected(env, n); got != 0 {
		t.Errorf("times out of range: %s", got)
	}
}
