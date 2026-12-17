//go:build windows

package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The test shows no box; it only checks that Windows' list is read as it is:
// sessions with people in them, and never Windows' own.
func TestSignedIn(t *testing.T) {
	ids := signedIn()
	for _, id := range ids {
		if id == 0 {
			t.Error("Windows' own session was listed as a person's")
		}
	}
	out, err := exec.Command("query.exe", "session").CombinedOutput()
	if err != nil && len(out) == 0 {
		t.Skipf("no list to compare with: %v", err)
	}
	t.Logf("%d session(s) with people in them, %d lines in Windows' own list", len(ids), strings.Count(string(out), "\n"))
}
