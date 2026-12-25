//go:build !windows

package admindir

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// Lock takes the lock that the file at path stands for, or fails with ErrHeld
// when another program has it. The system gives it back when the program
// ends, however it ends, so a lock is never left behind.
//
// Whoever may open the file, even only to read it, may take the lock and keep
// it. So root uses a file that is there already only when it is a plain file
// of root's that nobody else may open; any other is removed and made anew,
// and whoever kept the old one open keeps nothing.
func Lock(path string) (release func(), err error) {
	for try := 1; ; try++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return nil, err
		}
		if why := lockProblem(f); why != "" {
			same := stillAt(path, f)
			f.Close()
			if try >= 4 {
				return nil, fmt.Errorf("%s is not a lock that whitehat made (%s), and it could not be made anew. Delete it as root; whitehat makes it again", path, why)
			}
			// Another whitehat may have replaced it meanwhile, and may hold
			// the new one: only the file that was looked at is removed.
			if !same {
				continue
			}
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return nil, fmt.Errorf("%s is not a lock that whitehat made (%s), and it could not be removed: %v", path, why, err)
			}
			continue
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			f.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				return nil, ErrHeld
			}
			return nil, err
		}
		// A lock on a file that is no longer at path would keep nobody out.
		if !stillAt(path, f) {
			f.Close()
			if try >= 4 {
				return nil, fmt.Errorf("%s was replaced again and again while whitehat took its lock", path)
			}
			continue
		}
		return func() { f.Close() }, nil
	}
}

// stillAt reports whether path still names the open file f.
func stillAt(path string, f *os.File) bool {
	a, err := f.Stat()
	if err != nil {
		return false
	}
	b, err := os.Lstat(path)
	return err == nil && os.SameFile(a, b)
}

// lockProblem says why the open file is not a lock for root alone, or "".
// Without root it says nothing: the file is then the account's own matter.
func lockProblem(f *os.File) string {
	if os.Geteuid() != 0 {
		return ""
	}
	st, err := f.Stat()
	if err != nil {
		return "it could not be looked at: " + err.Error()
	}
	if !st.Mode().IsRegular() {
		return "it is not a plain file"
	}
	if s, ok := st.Sys().(*syscall.Stat_t); !ok || s.Uid != 0 {
		return "it does not belong to root"
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "others than root may open it"
	}
	return ""
}
