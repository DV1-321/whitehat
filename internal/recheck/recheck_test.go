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

// A check that changed nothing is no alarm: only one that failed or found
// something new is, and one where a finding went away is good. The findings
// still there are listed, each with why where whitehat can say it.
func TestToneAndLines(t *testing.T) {
	start := time.Date(2026, 12, 13, 21, 48, 0, 0, time.UTC)
	s := Status{Started: start, Host: "pc"}
	if s.Tone() != "" || s.Lines() != nil {
		t.Errorf("running: %q %v", s.Tone(), s.Lines())
	}
	s.Ended = start.Add(time.Minute)
	s.Still = []string{"a (medium)", "b (medium)"}
	s.Stayed = map[string]string{"a (medium)": "nothing newer to install yet; it waits on the makers"}
	if s.Tone() != "" {
		t.Errorf("nothing changed: %q", s.Tone())
	}
	if got := strings.Join(s.Lines(), "|"); got != "Still there: a (medium): nothing newer to install yet; it waits on the makers|Still there: b (medium)" {
		t.Errorf("lines: %s", got)
	}
	s.Gone = []string{"c (high)"}
	if s.Tone() != "good" {
		t.Errorf("one gone: %q", s.Tone())
	}
	s.New = []string{"d (low)"}
	if s.Tone() != "bad" {
		t.Errorf("one new: %q", s.Tone())
	}
	s.New, s.Error = nil, "it failed."
	if s.Tone() != "bad" || s.Lines() != nil {
		t.Errorf("failed: %q %v", s.Tone(), s.Lines())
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
	// What the other host says is shown without the codes a terminal acts on,
	// whether it reports a failure or answers without an inventory.
	for _, answer := range []string{"whitehat-remote: failed\nosquery \x1b[2J\x1b[31mwas\x07 not found\x1b]0;title\x07\n", "Access \x1b[1Adenied\x1b[0m\r\x08"} {
		_, err := Inventory("pc2", answer)
		if err == nil || strings.ContainsAny(err.Error(), "\x1b\x07\x08\r") || strings.Contains(err.Error(), "[2J") || strings.Contains(err.Error(), "itle") || !strings.Contains(err.Error(), "was not found") && !strings.Contains(err.Error(), "Access denied") {
			t.Errorf("%q: %q", answer, err)
		}
	}
	if !strings.Contains(RemoteScript, "collect -host ' + $env:WHITEHAT_TARGET + ' -o -") || strings.Contains(RemoteScript, "\n") {
		t.Error("the script on the other host is not the one read-only collection")
	}
}
