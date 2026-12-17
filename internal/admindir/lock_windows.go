//go:build windows

package admindir

import (
	"errors"
	"syscall"
	"unsafe"
)

// lockSDDL lets nobody but SYSTEM and Administrators open the lock's file:
// whoever could open it could keep whitehat from taking the lock.
const lockSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

// Lock takes the lock that the file at path stands for, or fails with ErrHeld
// when another program has it. Windows gives it back when the program ends,
// however it ends, so a lock is never left behind. The folder should be one
// Ensure made.
func Lock(path string) (release func(), err error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	sd, err := fromSDDL(lockSDDL)
	if err != nil {
		return nil, err
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(sd)))
	sa := syscall.SecurityAttributes{SecurityDescriptor: uintptr(sd)}
	sa.Length = uint32(unsafe.Sizeof(sa))
	// No sharing: the second one to open it is refused.
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, &sa, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL|openReparsePoint, 0)
	const sharingViolation = syscall.Errno(32)
	if errors.Is(err, sharingViolation) {
		return nil, ErrHeld
	}
	if err != nil {
		return nil, err
	}
	return func() { syscall.CloseHandle(h) }, nil
}
