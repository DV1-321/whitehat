//go:build !windows

package isolate

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The page's command runs in the terminal through sudo, which asks every
// time, and one command at a time has that terminal.
func TestElevateInTheTerminal(t *testing.T) {
	dir := t.TempDir()
	oT, oR, oS := openTerminal, isRoot, findSudo
	defer func() { openTerminal, isRoot, findSudo = oT, oR, oS }()
	screen, hold := filepath.Join(dir, "screen"), filepath.Join(dir, "hold")
	openTerminal = func() (*os.File, error) {
		return os.OpenFile(screen, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	}
	isRoot = func() bool { return false }
	sudo := filepath.Join(dir, "sudo")
	if err := os.WriteFile(sudo, []byte("#!/bin/sh\necho \"sudo: $*\"\nwhile [ -e '"+hold+"' ]; do sleep 0.05; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	findSudo = func() string { return sudo }
	os.WriteFile(hold, nil, 0o600)

	args := []string{"fix", "-env", "/home/pat/my env", "-yes", "-pause"}
	wait, err := ElevateWait("/opt/whitehat/whitehat", args)
	if err != nil {
		t.Fatal(err)
	}
	if !Asking() {
		t.Error("Ctrl+C would end the page")
	}
	if _, err := ElevateWait("/opt/whitehat/whitehat", args); err == nil || !strings.Contains(err.Error(), "still busy") {
		t.Errorf("a second command: %v", err)
	}
	os.Remove(hold)
	ended := make(chan struct{})
	go func() { wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Fatal("it waits for ever")
	}
	if Asking() {
		t.Error("the terminal was not given back")
	}
	b, _ := os.ReadFile(screen)
	for _, want := range []string{"  /opt/whitehat/whitehat fix -env '/home/pat/my env' -yes\n", "sudo: -k -- /opt/whitehat/whitehat fix -env /home/pat/my env -yes\n", "Go on in the page"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("without %q:\n%s", want, b)
		}
	}
	if args[len(args)-1] != "-pause" {
		t.Error("the caller's arguments were changed")
	}
	if err := Elevate("/opt/whitehat/whitehat", args); err != nil {
		t.Errorf("once more: %v", err)
	}
	for end := time.Now().Add(20 * time.Second); Asking() && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}

	openTerminal = func() (*os.File, error) { return nil, errors.New("there is no terminal") }
	if _, err := ElevateWait("/opt/whitehat/whitehat", args); err == nil || !strings.Contains(err.Error(), "there is no terminal. Run this yourself in a terminal: sudo /opt/whitehat/whitehat fix -env '/home/pat/my env' -yes") {
		t.Errorf("%v", err)
	}
	findSudo = func() string { return "" }
	if _, err := Sudo("/opt/whitehat/whitehat", args); err == nil {
		t.Error("without sudo")
	}
	isRoot = func() bool { return true }
	if c, err := Sudo("/opt/whitehat/whitehat", args, "-k"); err != nil || c.Path != "/opt/whitehat/whitehat" || len(c.Args) != 1+len(args) {
		t.Errorf("%v, %v", c, err)
	}
}

func TestCommandLine(t *testing.T) {
	if got, want := CommandLine("/opt/a b", []string{"-x", "it's", "", "$HOME"}), `'/opt/a b' -x 'it'\''s' '' '$HOME'`; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}
