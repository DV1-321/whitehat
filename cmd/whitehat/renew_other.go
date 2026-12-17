//go:build !windows

package main

import "os/exec"

// ownWindow: the program goes on in the same terminal, so this one stays until
// it ends. A test puts its own here.
var ownWindow = func(*exec.Cmd) bool { return false }

var useOwnWindow = func() {}
