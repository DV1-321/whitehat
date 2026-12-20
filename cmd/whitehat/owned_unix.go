//go:build !windows

package main

import (
	"os"
	"syscall"
)

// ownedByMe reports whether the folder dir belongs to the account this runs
// as.
func ownedByMe(dir string) bool {
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return false
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == os.Getuid()
}
