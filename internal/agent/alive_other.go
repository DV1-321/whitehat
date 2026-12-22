//go:build !windows

package agent

import (
	"errors"
	"syscall"
)

// processAlive reports whether a process with this number is running. One
// that belongs to another account answers "not permitted", and is running.
func processAlive(pid int) bool {
	return !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}
