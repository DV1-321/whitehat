//go:build !windows

package hidden

import (
	"os"
	"os/exec"
)

// Input stops the terminal from showing what is typed, with the system's
// own stty. hidden is false when that did not work (the input is a pipe).
func Input() (restore func(), hidden bool) {
	run := func(arg string) error {
		c := exec.Command("/bin/stty", arg)
		c.Stdin = os.Stdin
		return c.Run()
	}
	if run("-echo") != nil {
		return func() {}, false
	}
	return func() { run("echo") }, true
}
