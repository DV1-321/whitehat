package main

import (
	"os"
	"syscall"
	"unsafe"
)

// personTypes reports whether this program's input is a console. The null
// device counts as a character device too, and is what a program started by
// another one often reads from, so the kind of file does not tell; only a
// console has a console mode.
func personTypes() bool {
	var mode uint32
	r, _, _ := syscall.NewLazyDLL("kernel32.dll").NewProc("GetConsoleMode").Call(os.Stdin.Fd(), uintptr(unsafe.Pointer(&mode)))
	return r != 0
}
