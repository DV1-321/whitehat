//go:build windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

// ownWindow gives the program cmd starts a window of its own. The window of
// this one closes with it, whatever else runs in it: Windows Terminal closes a
// window when the program it was opened for ends.
//
// A test puts its own here.
var ownWindow = func(cmd *exec.Cmd) bool {
	const createNewConsole = 0x10
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNewConsole}
	return true
}

// useOwnWindow makes what this program says go to its own window. It was
// started by another program, which handed it no output.
var useOwnWindow = func() {
	if f, err := os.OpenFile("CONOUT$", os.O_RDWR, 0); err == nil {
		os.Stdout, os.Stderr = f, f
	}
}
