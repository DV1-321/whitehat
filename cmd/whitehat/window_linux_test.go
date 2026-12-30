package main

import (
	"os/exec"
	"testing"

	"whitehat/internal/hidden"
)

// A terminal that was opened for a program closes with it: the program leads
// the session there. In a terminal a person types in, the shell does.
func TestClosesWindow(t *testing.T) {
	if got := windowOf(t, hidden.Apart); got != "closes true, keyboard false" {
		t.Errorf("in a session of its own: %s", got)
	}
	if got := windowOf(t, func(*exec.Cmd) {}); got != "closes false, keyboard false" {
		t.Errorf("in the session of this test: %s", got)
	}
}
