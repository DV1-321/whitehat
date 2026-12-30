//go:build !windows

package hidden

import (
	"os/exec"
	"syscall"
)

// Console is for Windows, where closing a window ends every program on its
// console.
func Console(*exec.Cmd) {}

// Apart gives the program c starts a session of its own, so that it goes on
// when the terminal whitehat runs in closes, or Ctrl+C is pressed in it. The
// menu of a Linux desktop opens a terminal that closes as soon as whitehat
// ends, and a browser takes a moment longer to come up.
func Apart(c *exec.Cmd) {
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.Setsid = true
}
