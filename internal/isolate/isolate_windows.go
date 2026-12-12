//go:build windows

package isolate

import (
	"context"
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
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (local) Up(ctx context.Context) ([]Adapter, error) {
	out, err := ps(ctx, `Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | ForEach-Object { "$($_.ifIndex)|$($_.Name)" }`)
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
