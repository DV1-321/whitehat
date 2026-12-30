//go:build !windows && !linux

package main

// closesWindow: the Mac's Terminal keeps its window, with what was said in it,
// when a program ends.
func closesWindow() bool { return false }
