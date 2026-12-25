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
// Values for it go in extra, as environment variables, and never into the
// command text.
func ps(ctx context.Context, command string, extra ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	// Windows' own PowerShell from the folder Windows names (see winps).
	cmd := exec.CommandContext(ctx, winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+command)
	cmd.Env = append(append([]string(nil), winps.Env(os.Environ())...), extra...)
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
	out, err := ps(ctx, `Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' -or $_.Status -eq 'Disconnected' } | ForEach-Object { `+listLine+` }`)
	if err != nil {
		return nil, err
	}
	return parseAdapters(out), nil
}

// Off lists the adapters that are disabled, physical or not: the recorded
// ones are looked for in it by their identifiers.
func (local) Off(ctx context.Context) ([]Adapter, error) {
	out, err := ps(ctx, `Get-NetAdapter | Where-Object { $_.Status -eq 'Disabled' } | ForEach-Object { `+listLine+` }`)
	if err != nil {
		return nil, err
	}
	return parseAdapters(out), nil
}

// Present lists every adapter Windows shows now. It leaves out one that is
// unplugged, and one it still lists for a moment as not present.
func (local) Present(ctx context.Context) ([]Adapter, error) {
	out, err := ps(ctx, `Get-NetAdapter | Where-Object { $_.Status -ne 'Not Present' } | ForEach-Object { `+listLine+` }`)
	if err != nil {
		return nil, err
	}
	return parseAdapters(out), nil
}

// listLine prints one adapter as index|identifier|name. The name is last
// because it is the one part a person chooses.
const listLine = `"$($_.ifIndex)|$($_.InterfaceGuid)|$($_.Name)"`

func parseAdapters(out string) []Adapter {
	var as []Adapter
	for _, line := range strings.Split(out, "\n") {
		f := strings.SplitN(strings.TrimSpace(line), "|", 3)
		if len(f) != 3 {
			continue
		}
		if n, err := strconv.Atoi(f[0]); err == nil {
			as = append(as, Adapter{Index: n, Name: f[2], GUID: cleanGUID(f[1])})
		}
	}
	return as
}

// The two variables the fixed command reads its adapters from.
const guidVar, indexVar = "WHITEHAT_ADAPTER_GUIDS", "WHITEHAT_ADAPTER_INDEXES"

// change is the fixed command that disables or enables the chosen adapters.
// It names no adapter itself: it reads the identifiers and index numbers
// from the two variables. It goes through the adapters one at a time, so one
// that fails does not stop the others, and ends with an error when one failed
// or was not found.
func change(verb string) string {
	return `$g = @($env:` + guidVar + ` -split ',' | Where-Object { $_ }); ` +
		`$i = @($env:` + indexVar + ` -split ',' | Where-Object { $_ }); ` +
		`$a = @(Get-NetAdapter | Where-Object { $g -contains ($_.InterfaceGuid -replace '[{}]', '') -or $i -contains [string]$_.ifIndex }); ` +
		`$bad = 0; ` +
		`foreach ($x in $a) { try { $x | ` + verb + ` -Confirm:$false -ErrorAction Stop } catch { $bad++; Write-Output $_.Exception.Message } }; ` +
		`$want = $g.Count + $i.Count; ` +
		`if ($bad -gt 0 -or $a.Count -lt $want) { Write-Output "$($a.Count) of $want adapters found, $bad could not be changed"; exit 1 }`
}

func (local) set(ctx context.Context, verb string, adapters []Adapter) error {
	guids, indexes := selection(adapters)
	if guids == "" && indexes == "" {
		return errors.New("no adapter was named")
	}
	_, err := ps(ctx, change(verb), guidVar+"="+guids, indexVar+"="+indexes)
	return err
}

func (l local) Disable(ctx context.Context, adapters []Adapter) error {
	return l.set(ctx, "Disable-NetAdapter", adapters)
}

func (l local) Enable(ctx context.Context, adapters []Adapter) error {
	return l.set(ctx, "Enable-NetAdapter", adapters)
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
