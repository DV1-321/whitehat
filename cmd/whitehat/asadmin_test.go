package main

import (
	"errors"
	"flag"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// trialFlags is a command's flags as the person typed them.
func trialFlags(t *testing.T, name string, typed ...string) *flag.FlagSet {
	t.Helper()
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.String("env", "", "")
	fs.String("data", "", "")
	fs.String("key", "", "")
	fs.String("part", "", "")
	fs.Bool("all", false, "")
	fs.Bool("undo", false, "")
	fs.Bool("yes", false, "")
	fs.Bool("pause", false, "")
	if err := fs.Parse(typed); err != nil {
		t.Fatal(err)
	}
	return fs
}

// A command that lacks only administrator rights is started again with them
// by whitehat itself: with what the person typed, the folders by their whole
// paths, and on Windows in a window that stays.
func TestCommandAsksForAdministratorRights(t *testing.T) {
	oOS, oEl, oS, oE, oSudo, oT := thisOS, elevated, elevateSelf, selfExe, withSudo, atTerminal
	defer func() { thisOS, elevated, elevateSelf, selfExe, withSudo, atTerminal = oOS, oEl, oS, oE, oSudo, oT }()
	var asked []string
	var fails error
	elevated, atTerminal = func() bool { return false }, func() bool { return true }
	selfExe = func() (string, error) { return "whitehat", nil }
	elevateSelf = func(exe string, args []string) error { asked = args; return fails }
	withSudo = func(exe string, args []string) error { asked = args; return fails }
	whole := map[string]string{"env": "/home/a/whitehat", "data": "/var/data"}

	thisOS = "windows"
	need := needsAdmin("changing this computer needs administrator rights", trialFlags(t, "fix", "-env", ".", "-key", "a b", "-undo", "more"), whole)
	if got := need.Error(); !strings.HasSuffix(got, "run this from a window opened as administrator") {
		t.Errorf("said %q", got)
	}
	if err := withAdmin(need); err != nil {
		t.Fatal(err)
	}
	want := []string{"-window", "fix", "-env=/home/a/whitehat", "-key=a b", "-undo=true", "-data=/var/data", "more"}
	if !slices.Equal(asked, want) {
		t.Errorf("Windows was asked for %q, want %q", asked, want)
	}

	// Linux and macOS: sudo, in this terminal, so no window to keep.
	thisOS, asked = "linux", nil
	if got := need.Error(); !strings.HasSuffix(got, "run this with sudo") {
		t.Errorf("said %q", got)
	}
	if err := withAdmin(need); err != nil || !slices.Equal(asked, want[1:]) {
		t.Errorf("sudo was asked for %q (%v), want %q", asked, err, want[1:])
	}
	// What sudo started says itself why it failed.
	fails = errors.New("what was started did not go through")
	if err := withAdmin(need); err != fails {
		t.Errorf("a failed sudo start: %v", err)
	}
	thisOS = "windows"
	if err := withAdmin(need); err == nil || !strings.Contains(err.Error(), "could not ask") || !strings.Contains(err.Error(), "needs administrator rights") {
		t.Errorf("a refused prompt: %v", err)
	}
	fails = nil

	// A value "whole" replaces only what it knows; a flag the command does
	// not have is not invented.
	asked = nil
	withAdmin(needsAdmin("x", trialFlags(t, "fix", "-all"), map[string]string{"env": "/e", "part": "admin", "host": "h"}))
	if want := []string{"-window", "fix", "-all=true", "-env=/e", "-part=admin"}; !slices.Equal(asked, want) {
		t.Errorf("asked for %q, want %q", asked, want)
	}

	// Nobody is asked where nobody is watching, with the rights already
	// there, or for an error that is about something else.
	other := errors.New("the charter does not allow it")
	for name, c := range map[string]struct {
		err      error
		elevated bool
		terminal bool
	}{
		"-yes":           {needsAdmin("x", trialFlags(t, "fix", "-yes"), whole), false, true},
		"-pause":         {needsAdmin("x", trialFlags(t, "fix", "-pause"), whole), false, true},
		"no keyboard":    {needsAdmin("x", trialFlags(t, "fix"), whole), false, false},
		"elevated":       {needsAdmin("x", trialFlags(t, "fix"), whole), true, true},
		"another error":  {other, false, true},
		"nothing failed": {nil, false, true},
	} {
		asked = nil
		elevated, atTerminal = func() bool { return c.elevated }, func() bool { return c.terminal }
		if got := withAdmin(c.err); got != c.err || asked != nil {
			t.Errorf("%s: answered %v and asked for %q", name, got, asked)
		}
	}
}

func TestLeftWords(t *testing.T) {
	if got := leftWords(1); got != "1 more fix on this computer needs administrator rights" {
		t.Error(got)
	}
	if got := leftWords(3); got != "3 more fixes on this computer need administrator rights" {
		t.Error(got)
	}
}

// A command of two words, as "decoy plant" is, starts again as two words.
func TestTwoWordCommandStartsAgainAsTwoWords(t *testing.T) {
	fs := flag.NewFlagSet("decoy plant", flag.ContinueOnError)
	dir := fs.String("dir", "", "")
	if err := fs.Parse([]string{"-dir", "here"}); err != nil {
		t.Fatal(err)
	}
	var need *adminNeeded
	if !errors.As(needsAdmin("why", fs, map[string]string{"dir": wholePath(*dir)}), &need) {
		t.Fatal("not an adminNeeded")
	}
	if len(need.args) != 3 || need.args[0] != "decoy" || need.args[1] != "plant" || !filepath.IsAbs(strings.TrimPrefix(need.args[2], "-dir=")) {
		t.Fatalf("args = %q", need.args)
	}
}
