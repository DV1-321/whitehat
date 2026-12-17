//go:build windows

package hidden

import (
	"os"
	"syscall"
	"unsafe"
)

// Input stops the console from showing what is typed. restore puts it
// back; hidden is false when the input is not a console (a pipe).
func Input() (restore func(), hidden bool) {
	const echo = 0x0004 // ENABLE_ECHO_INPUT
	k := syscall.NewLazyDLL("kernel32.dll")
	get, set := k.NewProc("GetConsoleMode"), k.NewProc("SetConsoleMode")
	h := os.Stdin.Fd()
	var mode uint32
	if r, _, _ := get.Call(h, uintptr(unsafe.Pointer(&mode))); r == 0 {
		return func() {}, false
	}
	if r, _, _ := set.Call(h, uintptr(mode&^echo)); r == 0 {
		return func() {}, false
	}
	return func() { set.Call(h, uintptr(mode)) }, true
}
