package admindir

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// withAdminRights makes Lock treat files the way a whitehat with
// administrator rights does, whatever rights the test itself runs with.
func withAdminRights(t *testing.T) {
	t.Helper()
	old := asAdmin
	asAdmin = func() bool { return true }
	t.Cleanup(func() { asAdmin = old })
}

// wide is a path as Windows takes it.
func wide(t *testing.T, path string) *uint16 {
	t.Helper()
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// planted is a file at a lock's name that the account running the test made
// in its own folder, so one that this account may change.
func planted(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "x.lock")
	if err := os.WriteFile(p, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := syscall.CreateFile(wide(t, p), readControl, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil,
		syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	why := lockProblem(h)
	syscall.CloseHandle(h)
	if why == "" {
		t.Skip("a file made here is one that only administrators can change")
	}
	return p
}

// A file that was at the lock's name before, and that an account without
// administrator rights could change, is not used: it is made anew.
func TestLockReplacesAFileThatIsNotItsOwn(t *testing.T) {
	p := planted(t)
	withAdminRights(t)
	release, err := Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 0 {
		t.Errorf("the planted file is still there, with %d bytes", st.Size())
	}
	release()
}

// A program that keeps such a file open does not pass for another whitehat.
func TestLockSaysWhenAFileThatIsNotItsOwnIsKeptOpen(t *testing.T) {
	p := planted(t)
	h, err := syscall.CreateFile(wide(t, p), syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	withAdminRights(t)
	release, err := Lock(p)
	if err == nil {
		release()
		syscall.CloseHandle(h)
		t.Fatal("a lock was taken on a file that another program keeps open")
	}
	if errors.Is(err, ErrHeld) || !strings.Contains(err.Error(), "without administrator rights") {
		t.Errorf("kept open: %v", err)
	}
	// Without administrator rights nothing is looked at: it is held.
	asAdmin = func() bool { return false }
	if _, err := Lock(p); !errors.Is(err, ErrHeld) {
		t.Errorf("kept open, without administrator rights: %v", err)
	}
	asAdmin = func() bool { return true }
	syscall.CloseHandle(h)
	release, err = Lock(p)
	if err != nil {
		t.Fatalf("once it is no longer kept open: %v", err)
	}
	release()
}

// Without administrator rights a file that is there is used as before.
func TestLockWithoutAdminRightsUsesWhatIsThere(t *testing.T) {
	p := planted(t)
	old := asAdmin
	asAdmin = func() bool { return false }
	t.Cleanup(func() { asAdmin = old })
	release, err := Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if b, _ := os.ReadFile(p); string(b) != "planted" {
		t.Errorf("the file was changed: %q", b)
	}
}
