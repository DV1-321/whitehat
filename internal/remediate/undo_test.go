package remediate

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An undo ends the following of a fix, whether or not it names the host.
func TestUndoEndsFollowing(t *testing.T) {
	for _, host := range []string{`,"host":"h1"`, ""} {
		dir := t.TempDir()
		log := `{"at":"2026-12-02T10:00:00Z","control":"smb1-off","host":"h1","action":"fix","outcome":"fixed","mode":"asked"}` + "\n"
		os.WriteFile(filepath.Join(dir, LogName), []byte(log), 0o640)
		since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		if got := Fixes(dir, since); len(got) != 1 {
			t.Fatalf("before the undo: %+v", got)
		}
		if _, ok := Settled(dir, "h1", "control", "smb1-off", since); !ok {
			t.Fatal("the fix is not settled before the undo")
		}
		log += `{"at":"2026-12-02T11:00:00Z","control":"smb1-off"` + host + `,"action":"undo","outcome":"undone","mode":"asked"}` + "\n"
		os.WriteFile(filepath.Join(dir, LogName), []byte(log), 0o640)
		if got := Fixes(dir, since); len(got) != 0 {
			t.Errorf("undo with host %q: still followed: %+v", host, got)
		}
		if _, ok := Settled(dir, "h1", "control", "smb1-off", since); ok {
			t.Errorf("undo with host %q: still settled", host)
		}
	}
}
