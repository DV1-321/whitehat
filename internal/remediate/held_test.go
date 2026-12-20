package remediate

import (
	"context"
	"strings"
	"testing"
	"time"
)

// heldRun answers the program-updates check with "before" programs, then,
// after the fix, with "after" programs, and the fix with the given lines.
func heldRun(t *testing.T, before, after, said string) Result {
	t.Helper()
	var c Control
	for _, k := range Controls {
		if k.ID == "program-updates" {
			c = k
		}
	}
	fixed := false
	run := func(_ context.Context, command, _ string) (string, error) {
		switch command {
		case c.Check:
			if fixed {
				return after, nil
			}
			return before, nil
		case c.Fix:
			fixed = true
			return said, nil
		}
		return "ok", nil
	}
	opt := Options{Target: "E", LogDir: t.TempDir(), Mode: "asked", Only: []string{c.ID}, Now: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}
	for _, r := range Apply(context.Background(), run, opt) {
		if r.ID == c.ID {
			return r
		}
	}
	t.Fatal("program-updates was not looked at")
	return Result{}
}

// When everything still waiting is what the fix leaves alone on purpose,
// the result is "held", not "stuck": nobody needs to do anything.
func TestAllLeftAloneIsHeld(t *testing.T) {
	r := heldRun(t, "bad:1 programs have a newer version", "bad:1 programs have a newer version",
		"left:Microsoft.OpenSSH.Preview (this connection runs on it)\n")
	if r.State != Held || !strings.Contains(r.Detail, "left alone on purpose") || strings.Contains(r.Detail, "needs a person") {
		t.Errorf("%+v", r)
	}
}

// When some were installed and the rest is left alone on purpose, the
// detail says so instead of saying the rest needs a person.
func TestPartlyFixedRestLeftAlone(t *testing.T) {
	r := heldRun(t, "bad:3 programs have a newer version", "bad:1 programs have a newer version",
		"left:Microsoft.OpenSSH.Preview (this connection runs on it)\n")
	if r.State != "fixed" || !strings.Contains(r.Detail, "what is left, it leaves alone on purpose") || strings.Contains(r.Detail, "needs a person") {
		t.Errorf("%+v", r)
	}
}

// A program left that the fix did not name still needs a person.
func TestLeftOverStillNeedsPerson(t *testing.T) {
	r := heldRun(t, "bad:2 programs have a newer version", "bad:2 programs have a newer version",
		"left:Microsoft.OpenSSH.Preview (this connection runs on it)\n")
	if r.State != "stuck" {
		t.Errorf("%+v", r)
	}
	r = heldRun(t, "bad:3 programs have a newer version", "bad:2 programs have a newer version",
		"left:Microsoft.OpenSSH.Preview (this connection runs on it)\n")
	if r.State != "fixed" || !strings.Contains(r.Detail, "what is left needs a person") {
		t.Errorf("%+v", r)
	}
}

func TestLeftAloneCount(t *testing.T) {
	for in, want := range map[string]int{
		"": 0,
		"Microsoft.OpenSSH.Preview, Tailscale.Tailscale (this connection runs on it)":            2,
		"big 2.1.0; zero 0.4.0; tiny 0.0.4 (a new major version can change how a program works)": 3,
		"one (why, with a comma)": 1,
	} {
		if got := leftAlone(in); got != want {
			t.Errorf("leftAlone(%q) = %d, want %d", in, got, want)
		}
	}
}
