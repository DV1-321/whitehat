//go:build windows

package hidden

import (
	"os/exec"
	"syscall"
)

// Console gives the program c starts a console of its own that nobody sees.
// On whitehat's own console it would be ended with it: when the person closes
// the window, or presses Ctrl+C in it.
func Console(c *exec.Cmd) {
	const createNoWindow = 0x08000000
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.CreationFlags |= createNoWindow
}

// Apart is for Linux: on Windows a program with windows of its own, such as a
// browser, does not end with whitehat's console.
func Apart(*exec.Cmd) {}
