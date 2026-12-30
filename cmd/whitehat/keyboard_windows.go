package main

import (
	"os"
	"syscall"
	"unsafe"
)

var kernel32 = syscall.NewLazyDLL("kernel32.dll")

// personTypes reports whether this program's input is a console. The null
// device counts as a character device too, and is what a program started by
// another one often reads from, so the kind of file does not tell; only a
// console has a console mode.
func personTypes() bool {
	var mode uint32
	r, _, _ := kernel32.NewProc("GetConsoleMode").Call(os.Stdin.Fd(), uintptr(unsafe.Pointer(&mode)))
	return r != 0
}

// closesWindow reports whether the window this program runs in closes when it
// ends: an icon opened it, and nothing else runs in it.
func closesWindow() bool { return !windowless() && consoleSharers() == 1 }

// windowless reports whether this program has no window for what it says.
func windowless() bool {
	w, _, _ := kernel32.NewProc("GetConsoleWindow").Call()
	return w == 0
}

// consoleSharers is how many programs run on this one's console, itself
// included; 0 when it has none.
func consoleSharers() int {
	var ids [1]uint32 // Windows says how many there are, also when they do not fit
	n, _, _ := kernel32.NewProc("GetConsoleProcessList").Call(uintptr(unsafe.Pointer(&ids[0])), uintptr(len(ids)))
	return int(n)
}
