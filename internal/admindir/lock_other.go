//go:build !windows

package admindir

import (
	"errors"
	"os"
	"syscall"
)

// Lock takes the lock that the file at path stands for, or fails with ErrHeld
// when another program has it. The system gives it back when the program
// ends, however it ends, so a lock is never left behind.
func Lock(path string) (release func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrHeld
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}
