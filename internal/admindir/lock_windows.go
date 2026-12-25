//go:build windows

package admindir

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
	"unsafe"
)

// lockSDDL lets nobody but SYSTEM and Administrators open the lock's file:
// whoever could open it could keep whitehat from taking the lock.
const lockSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

// lockOwner makes Administrators the owner of a lock's file, whoever of them
// made it. The owner of a file may always give themselves the right to open
// it, whatever its rules say.
const lockOwner = "O:BA"

const (
	sharingViolation    = syscall.Errno(32)
	deleteRight         = 0x10000
	fileDispositionInfo = 4 // SetFileInformationByHandle: remove the file when it is closed
	lockTries           = 4
)

var procSetFileInfo = syscall.NewLazyDLL("kernel32.dll").NewProc("SetFileInformationByHandle")

// asAdmin reports whether this program runs with administrator rights (or as
// SYSTEM). A test puts another answer here.
var asAdmin = sync.OnceValue(func() bool {
	const tokenElevation = 20
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer t.Close()
	var is, n uint32
	if err := syscall.GetTokenInformation(t, tokenElevation, (*byte)(unsafe.Pointer(&is)), 4, &n); err != nil {
		return false
	}
	return is != 0
})

// Lock takes the lock that the file at path stands for, or fails with ErrHeld
// when another program has it. Windows gives it back when the program ends,
// however it ends, so a lock is never left behind. The folder should be one
// Ensure made.
//
// Ensure leaves the files that were in a folder before it took the folder
// over with the owner they had. A file put at the lock's name by an account
// without administrator rights stays that account's own: it can open the file
// and keep it open, and whitehat would wait for "another whitehat" for as
// long as that program likes. So with administrator rights a file that is
// there already is used only when nobody but administrators owns it or may
// change it. Any other is removed and made anew, and when a program keeps
// such a file open, the error says that rather than ErrHeld.
func Lock(path string) (release func(), err error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	admin := asAdmin()
	for try := 1; ; try++ {
		h, err := makeLock(p, admin)
		if err == nil {
			return func() { syscall.CloseHandle(h) }, nil
		}
		if !errors.Is(err, syscall.ERROR_FILE_EXISTS) {
			return nil, err
		}
		// One is there. No sharing: the second one to open it is refused.
		access := uint32(syscall.GENERIC_READ | syscall.GENERIC_WRITE)
		if admin {
			access |= deleteRight
		}
		h, err = syscall.CreateFile(p, access, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL|openReparsePoint, 0)
		switch {
		case errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) && try < lockTries:
			continue // it was removed meanwhile
		case errors.Is(err, sharingViolation):
			if admin {
				// Looking at its owner and rules is not kept out by a
				// program that has the file open.
				if why, _ := one(path); why != "" {
					return nil, fmt.Errorf("%s is kept open by a program, and it could be changed without administrator rights (%s), so it is not a lock that whitehat made. End that program or restart the computer; whitehat then makes the file anew", path, why)
				}
			}
			return nil, ErrHeld
		case errors.Is(err, syscall.ERROR_ACCESS_DENIED) && admin && try < lockTries:
			// A lock that whitehat made lets every administrator open it.
			// This one does not, so it is not one; in a folder that Ensure
			// made, an administrator may remove it all the same.
			if syscall.DeleteFile(p) == nil {
				continue
			}
			return nil, fmt.Errorf("%s is not a lock that whitehat made, and it could not be opened or removed: %v. Delete it with administrator rights; whitehat makes it again", path, err)
		case err != nil:
			return nil, err
		}
		if !admin {
			return func() { syscall.CloseHandle(h) }, nil
		}
		why := lockProblem(h)
		if why == "" {
			return func() { syscall.CloseHandle(h) }, nil
		}
		// Removed through the handle: what was looked at is what goes.
		err = removeOpen(h)
		syscall.CloseHandle(h)
		if err != nil || try >= lockTries {
			return nil, fmt.Errorf("%s could be changed without administrator rights (%s), so whitehat does not use it as a lock, and it could not be removed. Delete it with administrator rights; whitehat makes it again", path, why)
		}
	}
}

// makeLock makes the lock's file and fails when one is there. With
// administrator rights it belongs to Administrators.
func makeLock(p *uint16, admin bool) (syscall.Handle, error) {
	if admin {
		h, err := makeLockAs(p, lockOwner+lockSDDL)
		// An account that may not name Administrators as owner: the file is
		// its own then, as it is without administrator rights.
		if !errors.Is(err, errInvalidOwner) {
			return h, err
		}
	}
	return makeLockAs(p, lockSDDL)
}

func makeLockAs(p *uint16, sddl string) (syscall.Handle, error) {
	sd, err := fromSDDL(sddl)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(sd)))
	sa := syscall.SecurityAttributes{SecurityDescriptor: uintptr(sd)}
	sa.Length = uint32(unsafe.Sizeof(sa))
	return syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, &sa, syscall.CREATE_NEW, syscall.FILE_ATTRIBUTE_NORMAL|openReparsePoint, 0)
}

// lockProblem says why the open file is not a lock that only administrators
// own and may change, or "".
func lockProblem(h syscall.Handle) string {
	var fi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &fi); err != nil {
		return "it could not be looked at: " + err.Error()
	}
	if fi.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "it is a link"
	}
	sddl, err := securityOf(h)
	if err != nil {
		return "its access rules could not be read: " + err.Error()
	}
	return sddlProblem(sddl)
}

// removeOpen removes the open file itself (a link, not what it points to)
// once its handle is closed.
func removeOpen(h syscall.Handle) error {
	remove := [1]byte{1}
	if r, _, e := procSetFileInfo.Call(uintptr(h), fileDispositionInfo, uintptr(unsafe.Pointer(&remove[0])), 1); r == 0 {
		return e
	}
	return nil
}
