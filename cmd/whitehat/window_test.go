package main

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// windowOf starts this program once more as TestWindowOf, changed by how, and
// returns what it says about its window.
func windowOf(t *testing.T, how func(*exec.Cmd)) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestWindowOf$")
	cmd.Env = append(os.Environ(), "WHITEHAT_TEST_WINDOW=1")
	how(cmd)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	said, _, _ := strings.Cut(string(out), "\n")
	return strings.TrimSpace(said)
}

// TestWindowOf is no test of its own; see windowOf.
func TestWindowOf(t *testing.T) {
	if os.Getenv("WHITEHAT_TEST_WINDOW") == "" {
		t.Skip("only for the tests of the window")
	}
	fmt.Printf("closes %v, keyboard %v\n", closesWindow(), atTerminal())
}

// A double-click names no command and opens the page. A start in a window that
// stays, or on a system where no icon starts the bare program, is told what
// the commands are.
func TestDoubleClickOpensThePage(t *testing.T) {
	oOS, oIcon := thisOS, fromIcon
	defer func() { thisOS, fromIcon = oOS, oIcon }()
	for _, c := range []struct {
		os   string
		icon bool
		args []string
		want []string
	}{
		{"windows", true, []string{"w"}, []string{"w", "ui"}},
		{"windows", true, []string{"w", "doctor"}, []string{"w", "doctor"}},
		{"windows", false, []string{"w"}, []string{"w"}},
		{"linux", true, []string{"w"}, []string{"w"}},
	} {
		thisOS, fromIcon = c.os, func() bool { return c.icon }
		if got := meant(c.args); !slices.Equal(got, c.want) {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// Whoever has the port that was asked for, the person hears what to do.
func TestPortIsTaken(t *testing.T) {
	ln, ln6, err := listenLocal(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if ln6 != nil {
		defer ln6.Close()
	}
	_, port, _ := strings.Cut(ln.Addr().String(), ":")
	n := 0
	fmt.Sscan(port, &n)
	if _, _, _, err := listenSteady(t.TempDir(), n); err == nil || !strings.Contains(err.Error(), "already uses port "+port) || !strings.Contains(err.Error(), "Stop this page") {
		t.Errorf("%v", err)
	}
}
