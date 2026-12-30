//go:build windows

package main

import (
	"strings"
	"syscall"
	"unsafe"
)

// The live watch runs from the moment the computer is on, in Windows' own
// session, where no one can see a window. A message box it shows has to go to
// the people who are signed in; Windows does that for a program with
// administrator rights (WTSSendMessage).

var (
	wtsapi       = syscall.NewLazyDLL("wtsapi32.dll")
	wtsEnumerate = wtsapi.NewProc("WTSEnumerateSessionsW")
	wtsSend      = wtsapi.NewProc("WTSSendMessageW")
	wtsFree      = wtsapi.NewProc("WTSFreeMemory")
	sessionOf    = kernel32.NewProc("ProcessIdToSessionId")
)

// wtsSession is Windows' WTS_SESSION_INFOW.
type wtsSession struct {
	id    uint32
	name  *uint16
	state int32
}

// unseen reports whether this program runs where no one sees its windows.
func unseen() bool {
	var id uint32
	ok, _, _ := sessionOf.Call(uintptr(syscall.Getpid()), uintptr(unsafe.Pointer(&id)))
	return ok != 0 && id == 0
}

// signedIn lists the sessions people are signed in to: the one at the screen,
// locked or not, and those that were left signed in behind another.
func signedIn() []uint32 {
	var list *wtsSession
	var n uint32
	if ok, _, _ := wtsEnumerate.Call(0, 0, 1, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&n))); ok == 0 || list == nil {
		return nil
	}
	defer wtsFree.Call(uintptr(unsafe.Pointer(list)))
	const active, disconnected = 0, 4
	var ids []uint32
	for _, s := range unsafe.Slice(list, n) {
		if s.id != 0 && (s.state == active || s.state == disconnected) {
			ids = append(ids, s.id)
		}
	}
	return ids
}

// boxFor shows a message box to whoever is signed in to the session id, and
// does not wait for it. seconds is when it closes by itself; 0: never.
func boxFor(id uint32, title, text string, seconds int) bool {
	const okWarning = 0x30 // MB_OK | MB_ICONWARNING
	t, err := syscall.UTF16FromString(title)
	if err != nil {
		return false
	}
	m, err := syscall.UTF16FromString(text)
	if err != nil {
		return false
	}
	var answer uint32
	ok, _, _ := wtsSend.Call(0, uintptr(id),
		uintptr(unsafe.Pointer(&t[0])), uintptr(2*(len(t)-1)),
		uintptr(unsafe.Pointer(&m[0])), uintptr(2*(len(m)-1)),
		okWarning, uintptr(seconds), uintptr(unsafe.Pointer(&answer)), 0)
	return ok != 0
}

// showBox shows a message box to the person at this program's own session and
// waits until it is closed. The text is shown as it is, whatever is in it.
func showBox(title, text string) {
	const okWarning, foreground = 0x30, 0x10000
	t, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return
	}
	m, err := syscall.UTF16PtrFromString(strings.ReplaceAll(text, "\x00", ""))
	if err != nil {
		return
	}
	syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), okWarning|foreground)
}

// boxForAll shows a message box to everyone who is signed in.
func boxForAll(title, text string) {
	for _, id := range signedIn() {
		boxFor(id, title, text, 0)
	}
}
