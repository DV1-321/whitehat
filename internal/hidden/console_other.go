//go:build !windows

package hidden

import "os/exec"

// Console is for Windows, where closing a window ends every program on its
// console.
func Console(*exec.Cmd) {}
