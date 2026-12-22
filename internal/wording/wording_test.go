package wording

import (
	"strings"
	"testing"
)

func TestIn(t *testing.T) {
	was := OS
	defer func() { OS = was }()
	const text = "Install it. Windows asks for administrator approval; takes a few minutes."
	OS = "windows"
	if got := In(text); got != text {
		t.Errorf("on Windows: %s", got)
	}
	for _, sys := range []string{"linux", "darwin"} {
		OS = sys
		for in, want := range map[string]string{
			text: "Install it. You are asked for your password; takes a few minutes.",
			"Read-only; Windows asks for administrator approval.":   "Read-only; you are asked for your password.",
			"Approve the Windows prompt. A window shows each step.": "Type your password in the window whitehat was opened from (a terminal), not here. That window shows each step.",
			"Nothing to change here.":                               "Nothing to change here.",
		} {
			if got := In(in); got != want {
				t.Errorf("%s: %q, want %q", sys, got, want)
			}
		}
		if got := In("Press it (Windows asks once), or run: whitehat tasks -register"); strings.Contains(got, "Windows") || !strings.Contains(got, "sudo whitehat tasks") {
			t.Errorf("%s: %s", sys, got)
		}
	}
}

func TestArg(t *testing.T) {
	old := OS
	defer func() { OS = old }()
	OS = "windows"
	for in, want := range map[string]string{
		`C:\Users\jo\whitehat`:       `C:\Users\jo\whitehat`,
		`C:\Users\Jo Smith\whitehat`: `"C:\Users\Jo Smith\whitehat"`,
		`C:\a&b`:                     `"C:\a&b"`,
		``:                           `""`,
	} {
		if got := Arg(in); got != want {
			t.Errorf("windows Arg(%q) = %s, want %s", in, got, want)
		}
	}
	OS = "linux"
	for in, want := range map[string]string{
		`/home/jo/whitehat`:  `/home/jo/whitehat`,
		`/home/jo smith/env`: `'/home/jo smith/env'`,
		`/home/jo's/env`:     `'/home/jo'\''s/env'`,
		`/tmp/$(id)`:         `'/tmp/$(id)'`,
	} {
		if got := Arg(in); got != want {
			t.Errorf("linux Arg(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestCut(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{
		{"short", 10, "short"},
		{"exactly", 7, "exactly"},
		{"abcdef", 3, "abc..."},
		{"aé", 2, "a..."},  // é is two bytes: not half of it
		{"日本語", 4, "日..."}, // three bytes each
		{"日本語", 2, "..."},
		{"x", -1, "..."},
	} {
		if got := Cut(c.in, c.n); got != c.want {
			t.Errorf("Cut(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}

func TestCount(t *testing.T) {
	if got := Count(1, "answer", "answers"); got != "1 answer" {
		t.Error(got)
	}
	if got := Count(0, "answer", "answers"); got != "0 answers" {
		t.Error(got)
	}
}
