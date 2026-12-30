package main

import (
	"os"
	"syscall"
)

// closesWindow reports whether the terminal this program runs in closes when
// it ends: the desktop's menu opened it for this program, which then leads the
// terminal's session. In a terminal a person types in, the shell does.
func closesWindow() bool {
	sid, _, e := syscall.Syscall(syscall.SYS_GETSID, 0, 0, 0)
	return e == 0 && int(sid) == os.Getpid()
}
