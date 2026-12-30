//go:build !windows

package hidden

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// A program started apart is in no group of whitehat's: what ends the group,
// such as the terminal that closes, does not end it.
func TestApart(t *testing.T) {
	if os.Getenv("WHITEHAT_TEST_APART") == "1" {
		if syscall.Getpgrp() == os.Getpid() {
			os.Stdout.WriteString("apart\n")
		} else {
			os.Stdout.WriteString("together\n")
		}
		os.Exit(0)
	}
	for _, apart := range []bool{false, true} {
		c := exec.Command(os.Args[0], "-test.run=^TestApart$")
		c.Env = append(os.Environ(), "WHITEHAT_TEST_APART=1")
		want := "together"
		if apart {
			Apart(c)
			want = "apart"
		}
		out, err := c.Output()
		if got := strings.TrimSpace(string(out)); err != nil || got != want {
			t.Errorf("%q, want %q; %v", got, want, err)
		}
	}
}
