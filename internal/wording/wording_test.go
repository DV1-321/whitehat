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
