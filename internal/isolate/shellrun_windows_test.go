package isolate

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The elevated start itself needs Windows' prompt and cannot run in a test.
// This starts a harmless program the same way, without elevation, to prove
// that Windows accepts the request and hands back a process that ends.
func TestShellRunGivesAProcessToWaitFor(t *testing.T) {
	cmd := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if _, err := os.Stat(cmd); err != nil {
		t.Skip("no cmd.exe:", err)
	}
	h, err := shellRun("open", cmd, "/c exit 0", 0)
	if err != nil {
		t.Fatal(err)
	}
	if h == 0 {
		t.Fatal("no process handle")
	}
	defer syscall.CloseHandle(h)
	if r, err := syscall.WaitForSingleObject(h, 20000); err != nil || r != syscall.WAIT_OBJECT_0 {
		t.Fatalf("the program did not end: %d %v", r, err)
	}
	if _, err := shellRun("open", filepath.Join(t.TempDir(), "none.exe"), "", 0); err == nil {
		t.Error("a missing program started")
	}
}
