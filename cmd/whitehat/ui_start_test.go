package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/charter"
)

// A folder that was named is never made by "whitehat ui": a mistyped path
// would become a second environment. The error says how to start one.
func TestUIDoesNotMakeANamedFolder(t *testing.T) {
	env := filepath.Join(t.TempDir(), "typo")
	err := cmdUI(context.Background(), []string{"-env", env, "-no-open"})
	if err == nil || !strings.Contains(err.Error(), "whitehat init -env") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(env); !os.IsNotExist(err) {
		t.Fatal("the folder was made")
	}
}

// What the Start menu entry relies on: an environment written with no name
// given is one whitehat accepts as it is.
func TestWriteStarterMakesAWorkingEnvironment(t *testing.T) {
	env := filepath.Join(t.TempDir(), "whitehat")
	if !blankCharter(env) {
		t.Fatal("a folder that is not there has a charter")
	}
	if _, err := writeStarter(env); err != nil {
		t.Fatal(err)
	}
	if blankCharter(env) {
		t.Fatal("no charter after writing one")
	}
	if _, err := charter.Load(filepath.Join(env, "CHARTER.md")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"inventory", "reports"} {
		if _, err := os.Stat(filepath.Join(env, d)); err != nil {
			t.Error(err)
		}
	}
}
