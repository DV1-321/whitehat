package recheck

import (
	"strings"
	"testing"
	"time"
)

func TestStatus(t *testing.T) {
	env := t.TempDir()
	if _, ok := Load(env); ok {
		t.Fatal("a folder without a note has none")
	}
	start := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	s := Status{Started: start, Host: "pc1", Why: "after a fix"}
	if err := Save(env, s); err != nil {
		t.Fatal(err)
	}
	got, ok := Load(env)
	if !ok || !got.Running(start.Add(time.Minute)) || got.Recent(start.Add(time.Minute)) {
		t.Fatalf("a started check is running: %+v", got)
	}
	if !strings.Contains(got.Text(), "is reading pc1 again") {
		t.Errorf("running: %s", got.Text())
	}
	// A check that never said it ended is not waited for past the limit.
	if got.Running(start.Add(Limit + time.Second)) {
		t.Error("a check is waited for past the limit")
	}

	s.Ended, s.Gone, s.Still = start.Add(3*time.Minute), []string{"Firewall is off (high)"}, []string{"a (low)", "b (low)"}
	Save(env, s)
	got, _ = Load(env)
	text := got.Text()
	if got.Running(s.Ended) || !got.Recent(s.Ended.Add(time.Minute)) || got.Recent(s.Ended.Add(Shown+time.Second)) {
		t.Errorf("an ended check is shown for a while only: %+v", got)
	}
	for _, want := range []string{"1 finding is gone: Firewall is off (high).", "2 findings are still there."} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in: %s", want, text)
		}
	}

	s.Gone, s.Still, s.New = nil, nil, []string{"c (medium)"}
	if text := s.Text(); !strings.Contains(text, "No finding went away.") || !strings.Contains(text, "1 finding is new: c (medium).") || !strings.Contains(text, "Nothing is left open on pc1.") {
		t.Errorf("nothing gone: %s", text)
	}
	s.Error = "the collection did not finish: osquery was not found."
	if text := s.Text(); !strings.Contains(text, "did not finish: the collection did not finish") || !strings.Contains(text, "from before") {
		t.Errorf("failed: %s", text)
	}
}

func TestTextNamesExpected(t *testing.T) {
	s := Status{Started: time.Unix(1, 0), Ended: time.Unix(2, 0), Host: "pc", Expected: []string{"a (high)", "b (low)"}}
	got := s.Text()
	if !strings.Contains(got, "Nothing is left open on pc.") || !strings.Contains(got, "2 more are ones you said you expect") {
		t.Fatalf("text = %q", got)
	}
}
