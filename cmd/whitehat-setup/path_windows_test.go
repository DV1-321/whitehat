//go:build windows

package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"

	"whitehat/internal/setup"
)

// The search path is edited in a scratch key of the account running the
// test, never in the computer's own.
func TestEditPath(t *testing.T) {
	sub := fmt.Sprintf(`Software\whitehat-setup-test-%d`, os.Getpid())
	full := `HKCU\` + sub
	const before = `%SystemRoot%\system32;C:\Tools`
	const dir = `C:\Program Files\whitehat`
	if out, err := sys("reg.exe", "add", full, "/v", "Path", "/t", "REG_EXPAND_SZ", "/d", before, "/f"); err != nil {
		t.Skipf("cannot make a scratch registry key: %v %s", err, out)
	}
	defer sys("reg.exe", "delete", full, "/f")
	read := func() string {
		out, err := sys("reg.exe", "query", full, "/v", "Path")
		if err != nil {
			t.Fatalf("reading back: %v %s", err, out)
		}
		return out
	}

	wrote, err := editPath(syscall.HKEY_CURRENT_USER, sub, func(p string) (string, bool) { return setup.PathWith(p, dir) })
	if err != nil || !wrote {
		t.Fatalf("adding: wrote=%v err=%v", wrote, err)
	}
	if got := read(); !strings.Contains(got, "REG_EXPAND_SZ") || !strings.Contains(got, before+";"+dir) {
		t.Fatalf("after adding, the value reads:\n%s", got)
	}
	if wrote, err := editPath(syscall.HKEY_CURRENT_USER, sub, func(p string) (string, bool) { return setup.PathWith(p, dir) }); err != nil || wrote {
		t.Fatalf("adding twice: wrote=%v err=%v", wrote, err)
	}
	wrote, err = editPath(syscall.HKEY_CURRENT_USER, sub, func(p string) (string, bool) { return setup.PathWithout(p, dir) })
	if err != nil || !wrote {
		t.Fatalf("removing: wrote=%v err=%v", wrote, err)
	}
	if got := read(); !strings.Contains(got, "REG_EXPAND_SZ") || !strings.HasSuffix(strings.TrimSpace(got), before) {
		t.Fatalf("after removing, the value reads:\n%s", got)
	}

	// An empty path is never written to.
	sys("reg.exe", "add", full, "/v", "Path", "/t", "REG_SZ", "/d", "", "/f")
	if wrote, err := editPath(syscall.HKEY_CURRENT_USER, sub, func(p string) (string, bool) { return setup.PathWith(p, dir) }); err == nil || wrote {
		t.Fatalf("an empty path was written to: wrote=%v err=%v", wrote, err)
	}
}
