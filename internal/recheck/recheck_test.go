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
	if text := s.Text(); !strings.Contains(text, "No finding went away.") || !strings.Contains(text, "1 finding is new: c (medium).") || !strings.Contains(text, "Nothing from before is still there.") || strings.Contains(text, "Nothing is left open") {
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

func TestInventory(t *testing.T) {
	ok := "noise before\r\nwhitehat-remote: begin\r\neyJh\r\nIjoxfQ==\r\nwhitehat-remote: end\r\n"
	if b, err := Inventory("pc2", ok); err != nil || string(b) != `{"a":1}` {
		t.Fatalf("got %q, %v", b, err)
	}
	for answer, want := range map[string]string{
		"whitehat-remote: not-elevated\n":                    "no administrator rights",
		"whitehat-remote: not-installed\n":                   "not installed on pc2",
		"whitehat-remote: failed\nosquery was\n not found\n": "did not finish: osquery was not found",
		"Access denied": "did not send an inventory. It answered: Access denied",
		"whitehat-remote: begin\n!!!\nwhitehat-remote: end": "arrived damaged",
		"whitehat-remote: begin\neyJh\n":                    "did not send an inventory",
	} {
		if _, err := Inventory("pc2", answer); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", answer, err, want)
		}
	}
	if !strings.Contains(RemoteScript, "collect -host ' + $env:WHITEHAT_TARGET + ' -o -") || strings.Contains(RemoteScript, "\n") {
		t.Error("the script on the other host is not the one read-only collection")
	}
}
