package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A command given no -env uses the current folder if it holds a charter, else
// the person's own environment once it exists, and never makes anything.
func TestPickEnv(t *testing.T) {
	home, work := t.TempDir(), t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	old, _ := os.Getwd()
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)

	if got := pickEnv(""); got != "" {
		t.Fatalf("nothing made yet: got %q", got)
	}
	if got := pickEnv("."); got != "." {
		t.Fatalf("fallback: got %q", got)
	}
	if err := cmdInit(nil); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(home, "whitehat")
	if blankCharter(own) {
		t.Fatalf("init without -env made no charter in %s", own)
	}
	if got := pickEnv(""); got != own {
		t.Fatalf("own environment: got %q, want %q", got, own)
	}
	if _, err := writeStarter(work); err != nil {
		t.Fatal(err)
	}
	if got := pickEnv(""); got != "." {
		t.Fatalf("current folder with a charter comes first: got %q", got)
	}
}
