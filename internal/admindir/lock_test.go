package admindir

import (
	"errors"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	release, err := Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := Lock(p); err == nil {
		again()
		t.Error("a lock that is held was taken")
	} else if (runtime.GOOS != "windows" || elevated()) && !errors.Is(err, ErrHeld) {
		t.Errorf("held: %v", err)
	}
	release()
	// Only administrators may open the file of a lock on Windows.
	if runtime.GOOS == "windows" && !elevated() {
		if _, err := Lock(p); err == nil {
			t.Error("the lock's file can be opened without administrator rights")
		}
		return
	}
	release, err = Lock(p)
	if err != nil {
		t.Fatalf("a lock that was given back: %v", err)
	}
	release()
}
