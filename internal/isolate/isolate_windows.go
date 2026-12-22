//go:build windows

package isolate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"whitehat/internal/winps"
)

type local struct{}

// ps runs one fixed PowerShell command with Windows' own PowerShell.
func ps(ctx context.Context, command string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	// Windows' own PowerShell from the folder Windows names (see winps).
	cmd := exec.CommandContext(ctx, winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+command)
	cmd.Env = winps.Env(os.Environ())
	// Do not hang past the time limit when a child keeps the output open.
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Up lists the physical adapters that carry traffic or could at any moment:
// those that are connected, and those that are switched on with nothing
// connected. A cable plugged in later, or a wireless network that comes back
// in range, would otherwise put a computer that was cut off back on the
// network.
func (local) Up(ctx context.Context) ([]Adapter, error) {
	out, err := ps(ctx, `Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' -or $_.Status -eq 'Disconnected' } | ForEach-Object { "$($_.ifIndex)|$($_.Name)" }`)
	if err != nil {
		return nil, err
	}
	var ups []Adapter
	for _, line := range strings.Split(out, "\n") {
		idx, name, ok := strings.Cut(strings.TrimSpace(line), "|")
		if n, err := strconv.Atoi(idx); ok && err == nil {
			ups = append(ups, Adapter{n, name})
		}
	}
	return ups, nil
}

func (local) Disable(ctx context.Context, indexes []int) error {
	_, err := ps(ctx, "Get-NetAdapter -InterfaceIndex "+indexList(indexes)+" | Disable-NetAdapter -Confirm:$false")
	return err
}

func (local) Enable(ctx context.Context, indexes []int) error {
	_, err := ps(ctx, "Get-NetAdapter -InterfaceIndex "+indexList(indexes)+" | Enable-NetAdapter -Confirm:$false")
	return err
}

// Manual is what a person has to do where whitehat cannot cut this computer
// off the network itself; nil where it can.
func Manual() error { return nil }

// Sudo is not for Windows.
func Sudo(string, []string, ...string) (*exec.Cmd, error) {
	return nil, errors.New("there is no sudo to use on Windows")
}

// Asking reports whether a command with administrator rights has the terminal
// of this program. On Windows it has a window of its own.
func Asking() bool { return false }

// Elevate starts this program again with administrator rights. Windows shows
// its own consent prompt (UAC) first; that prompt is the person's last say.
func Elevate(exe string, args []string) error {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	params, err := syscall.UTF16PtrFromString(strings.Join(quoted, " "))
	if err != nil {
		return err
	}
	r, _, _ := syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteW").Call(0,
		uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), uintptr(unsafe.Pointer(params)), 0, 1)
	if r <= 32 {
		return fmt.Errorf("Windows did not start the elevated command (code %d); it was refused or cancelled", r)
	}
	return nil
}

// ElevateWait is Elevate for a caller that wants to know when the elevated
// program has ended: the returned function waits for that. It is nil when
// Windows gave no process to wait for.
func ElevateWait(exe string, args []string) (func(), error) {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	h, err := shellRun("runas", exe, strings.Join(quoted, " "), 1)
	if err != nil {
		return nil, fmt.Errorf("Windows did not start the elevated command; it was refused or cancelled")
	}
	if h == 0 {
		return nil, nil
	}
	return func() {
		syscall.WaitForSingleObject(h, syscall.INFINITE)
		syscall.CloseHandle(h)
	}, nil
}

// shellExecuteInfo is Windows' SHELLEXECUTEINFOW.
type shellExecuteInfo struct {
	size      uint32
	mask      uint32
	hwnd      uintptr
	verb      *uint16
	file      *uint16
	params    *uint16
	dir       *uint16
	show      int32
	instApp   uintptr
	idList    uintptr
	class     *uint16
	keyClass  uintptr
	hotKey    uint32
	iconOrMon uintptr
	process   syscall.Handle
}

// shellRun starts a program through the shell and returns its process handle.
func shellRun(verb, exe, params string, show int32) (syscall.Handle, error) {
	// SEE_MASK_NOCLOSEPROCESS, and SEE_MASK_FLAG_NO_UI: a start that fails is
	// answered here, and Windows shows no error box of its own.
	const noCloseProcess, noUI = 0x40, 0x400
	v, err := syscall.UTF16PtrFromString(verb)
	if err != nil {
		return 0, err
	}
	f, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return 0, err
	}
	p, err := syscall.UTF16PtrFromString(params)
	if err != nil {
		return 0, err
	}
	info := shellExecuteInfo{mask: noCloseProcess | noUI, verb: v, file: f, params: p, show: show}
	info.size = uint32(unsafe.Sizeof(info))
	r, _, e := syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		return 0, e
	}
	return info.process, nil
}
