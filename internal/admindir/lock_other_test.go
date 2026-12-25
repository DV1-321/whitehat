//go:build !windows

package admindir

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func elevated() bool { return os.Geteuid() == 0 }

// As root: a file at the lock's name that is not root's own, or that others
// may open, is made anew, and whoever holds the old one holds nothing.
func TestLockReplacesAFileThatIsNotRoots(t *testing.T) {
	if !elevated() {
		t.Skip("needs root")
	}
	for _, how := range []string{"another account's", "open to others"} {
		p := filepath.Join(t.TempDir(), "x.lock")
		if err := os.WriteFile(p, []byte("planted"), 0o600); err != nil {
			t.Fatal(err)
		}
		var err error
		if how == "open to others" {
			err = os.Chmod(p, 0o644)
		} else {
			err = os.Chown(p, 12345, 12345)
		}
		if err != nil {
			t.Fatal(err)
		}
		held, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		release, err := Lock(p)
		held.Close()
		if err != nil {
			t.Fatalf("%s: %v", how, err)
		}
		release()
		st, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if s, _ := st.Sys().(*syscall.Stat_t); s == nil || s.Uid != 0 || st.Mode().Perm()&0o077 != 0 || st.Size() != 0 {
			t.Errorf("%s: the file is still the planted one: %v", how, st.Mode())
		}
	}
}
