//go:build windows

package main

import (
	"errors"
	"syscall"
	"unsafe"
)

// The search path of the computer, for every account. Program Files\whitehat
// can be changed only by administrators, so naming it here gives nobody a
// place to put a program of their own in front of another.
const machineEnvKey = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

// machinePath reads the computer's search path as it is written in the
// registry, hands it to change, and writes the answer back when change says
// it differs. The value keeps its kind, so entries such as %SystemRoot% stay
// as they were. It reports whether anything was written.
func machinePath(change func(string) (string, bool)) (bool, error) {
	const (
		wmSettingChg  = 0x001A
		hwndBroadcast = 0xFFFF
		abortIfHung   = 0x0002
	)
	wrote, err := editPath(syscall.HKEY_LOCAL_MACHINE, machineEnvKey, change)
	if err != nil || !wrote {
		return false, err
	}
	// Tell the programs that are open, so that a terminal opened from now on
	// has the new path without signing out first.
	env, _ := syscall.UTF16PtrFromString("Environment")
	var res uintptr
	syscall.NewLazyDLL("user32.dll").NewProc("SendMessageTimeoutW").Call(hwndBroadcast, wmSettingChg, 0,
		uintptr(unsafe.Pointer(env)), abortIfHung, 3000, uintptr(unsafe.Pointer(&res)))
	return true, nil
}

// editPath does the reading and writing for machinePath, on the "Path" value
// of one registry key.
func editPath(root syscall.Handle, sub string, change func(string) (string, bool)) (bool, error) {
	const (
		keySetValue = 0x0002
		keyWow64_64 = 0x0100
	)
	key, err := syscall.UTF16PtrFromString(sub)
	if err != nil {
		return false, err
	}
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(root, key, 0, syscall.KEY_QUERY_VALUE|keySetValue|keyWow64_64, &h); err != nil {
		return false, err
	}
	defer syscall.RegCloseKey(h)
	name, _ := syscall.UTF16PtrFromString("Path")
	var kind, n uint32
	if err := syscall.RegQueryValueEx(h, name, nil, &kind, nil, &n); err != nil {
		return false, err
	}
	if kind != syscall.REG_SZ && kind != syscall.REG_EXPAND_SZ {
		return false, errors.New("the computer's search path is not text")
	}
	buf := make([]uint16, n/2+2)
	n = uint32(len(buf) * 2)
	if err := syscall.RegQueryValueEx(h, name, nil, &kind, (*byte)(unsafe.Pointer(&buf[0])), &n); err != nil {
		return false, err
	}
	old := syscall.UTF16ToString(buf)
	if old == "" {
		// Never the first entry of an empty path: an empty answer is more
		// likely a failed read than a computer without a search path.
		return false, errors.New("the computer's search path reads as empty")
	}
	next, changed := change(old)
	if !changed {
		return false, nil
	}
	out, err := syscall.UTF16FromString(next)
	if err != nil {
		return false, err
	}
	adv := syscall.NewLazyDLL("advapi32.dll")
	if r, _, _ := adv.NewProc("RegSetValueExW").Call(uintptr(h), uintptr(unsafe.Pointer(name)), 0, uintptr(kind),
		uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)*2)); r != 0 {
		return false, syscall.Errno(r)
	}
	return true, nil
}
