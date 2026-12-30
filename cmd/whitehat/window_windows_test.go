package main

import (
	"os/exec"
	"syscall"
	"testing"

	"whitehat/internal/hidden"
)

// A window that was opened for a program closes with it. One that nobody sees
// does not count, nor one that other programs run in too.
func TestClosesWindow(t *testing.T) {
	// A window of its own, which is not shown here.
	if got := windowOf(t, func(c *exec.Cmd) {
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x10}
	}); got != "closes true, keyboard false" {
		t.Errorf("in a window of its own: %s", got)
	}
	if got := windowOf(t, hidden.Console); got != "closes false, keyboard false" {
		t.Errorf("without a window: %s", got)
	}
	if consoleSharers() == 0 {
		t.Skip("this test has no console to share")
	}
	if got := windowOf(t, func(*exec.Cmd) {}); got != "closes false, keyboard false" {
		t.Errorf("in the window of this test: %s", got)
	}
}

// The page of a program without a window goes on without one after an update,
// so nothing pops up; one in a window gets another window.
func TestWindowOfTheNextPage(t *testing.T) {
	const noWindow, newWindow = 0x08000000, 0x10
	cmd := exec.Command("whitehat.exe")
	own := ownWindow(cmd)
	want := uint32(newWindow)
	if windowless() {
		want = noWindow
	}
	if !own || cmd.SysProcAttr == nil || cmd.SysProcAttr.CreationFlags != want {
		t.Errorf("own %v, %+v, want the flags %#x", own, cmd.SysProcAttr, want)
	}
	t.Logf("this test runs without a window: %v", windowless())
}
