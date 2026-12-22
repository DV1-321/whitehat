//go:build !windows

package main

import "os"

// personTypes reports whether this program's input is a terminal. /dev/null is
// a character device as a terminal is, and is what a program started by
// another one often reads from, so it is told apart by name.
func personTypes() bool {
	st, err := os.Stdin.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(st, null)
}
