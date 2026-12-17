//go:build windows

package admindir

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	advapi32          = syscall.NewLazyDLL("advapi32.dll")
	procFromSDDL      = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procToSDDL        = advapi32.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	procGetSecurity   = advapi32.NewProc("GetSecurityInfo")
	procSetSecurity   = advapi32.NewProc("SetSecurityInfo")
	procOwnerOf       = advapi32.NewProc("GetSecurityDescriptorOwner")
	procDACLOf        = advapi32.NewProc("GetSecurityDescriptorDacl")
	errInvalidOwner   = syscall.Errno(1307) // ERROR_INVALID_OWNER: the token may not make Administrators the owner
	errNotPlainFolder = errors.New("it is not a plain folder (a link, or a file)")
)

const (
	seFileObject      = 1
	ownerInfo         = 0x1
	daclInfo          = 0x4
	protectedDACLInfo = 0x80000000
	readControl       = 0x20000
	writeDAC          = 0x40000
	writeOwner        = 0x80000
	openReparsePoint  = 0x00200000
)

// Ensure makes dir whitehat's folder that only administrators can change,
// or makes it so: an existing folder that someone else could change is taken
// over (owner Administrators, its own rules as above). What is already in
// it keeps its owner, and Problem goes on saying so for each such file until
// an administrator writes it again. A link or a file at that name is
// refused. It needs administrator rights.
func Ensure(dir string) error {
	return ensure(dir, protectedSDDL, func() bool { return Problem(dir) == "" })
}

// privateSDDL is the folder as EnsurePrivate makes it: that of protectedSDDL,
// and nobody else may read either.
const privateSDDL = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// EnsurePrivate is Ensure for a folder that nobody but SYSTEM and
// Administrators may read. Whoever may read a file may also open it and let
// nobody else at it for as long as they like, and so keep whitehat from its
// own notes; in such a folder no other account can.
func EnsurePrivate(dir string) error {
	private := func() bool { return rules(dir) == plain(privateSDDL) }
	if err := ensure(dir, privateSDDL, private); err != nil {
		return err
	}
	if !private() {
		return refused(dir, errNotPrivate.Error())
	}
	return nil
}

// rules is the owner and access rules of a plain folder, or "".
func rules(dir string) string {
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return ""
	}
	h, err := open(p, readControl)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	if plainFolder(h) != nil {
		return ""
	}
	sddl, _ := securityOf(h)
	return plain(sddl)
}

// plain leaves out whether the rules were given out by way of inheritance
// (AI), which Windows notes or not and which changes nothing about them.
func plain(sddl string) string {
	return strings.Replace(sddl, "D:PAI(", "D:P(", 1)
}

// ensure makes dir with the rules of sddl, or gives them to the folder that
// is there unless fine says that this one will do.
func ensure(dir, sddl string, fine func() bool) error {
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sd, err := fromSDDL(sddl)
	if err != nil {
		return err
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(sd)))
	sa := syscall.SecurityAttributes{SecurityDescriptor: uintptr(sd)}
	sa.Length = uint32(unsafe.Sizeof(sa))
	err = syscall.CreateDirectory(p, &sa)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errInvalidOwner):
		return fmt.Errorf("%s can be made only with administrator rights", dir)
	case !errors.Is(err, syscall.ERROR_ALREADY_EXISTS):
		return fmt.Errorf("%s could not be made: %v", dir, err)
	}
	if fine() {
		return nil
	}
	// Taken over through a handle to the folder itself, opened without
	// following a link: what is checked is what is changed.
	h, err := open(p, readControl|writeDAC|writeOwner)
	if err != nil {
		return fmt.Errorf("%s could be changed without administrator rights, and could not be taken over: %v", dir, err)
	}
	defer syscall.CloseHandle(h)
	if err := plainFolder(h); err != nil {
		return fmt.Errorf("%s: %v; whitehat does not take it over. Look at what it is, and remove it if you did not make it", dir, err)
	}
	var owner, dacl unsafe.Pointer
	var present, defaulted int32
	if r, _, e := procOwnerOf.Call(uintptr(sd), uintptr(unsafe.Pointer(&owner)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		return e
	}
	if r, _, e := procDACLOf.Call(uintptr(sd), uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		return e
	}
	if r, _, _ := procSetSecurity.Call(uintptr(h), seFileObject, ownerInfo|daclInfo|protectedDACLInfo, uintptr(owner), 0, uintptr(dacl), 0); r != 0 {
		return fmt.Errorf("%s could be changed without administrator rights, and could not be taken over: %v", dir, syscall.Errno(r))
	}
	if why := Problem(dir); why != "" {
		return refused(dir, why)
	}
	return nil
}

// Problem says, in words, why someone other than an administrator could
// change path, or "" when nobody could: it is a plain file or folder, not a
// link, owned by SYSTEM, Administrators or TrustedInstaller, and no rule
// gives anyone else a right to change it. For a file, its folder must be one
// such too: whoever may change the folder may replace what is in it.
func Problem(path string) string {
	why, dir := one(path)
	if why != "" || dir {
		return why
	}
	if why, _ := one(filepath.Dir(path)); why != "" {
		return "its folder " + filepath.Dir(path) + ": " + why
	}
	return ""
}

// one checks one file or folder, and says whether it is a folder.
func one(path string) (string, bool) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err.Error(), false
	}
	h, err := open(p, readControl)
	if err != nil {
		return "it could not be looked at: " + err.Error(), false
	}
	defer syscall.CloseHandle(h)
	var fi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &fi); err != nil {
		return "it could not be looked at: " + err.Error(), false
	}
	if fi.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "it is a link", false
	}
	sddl, err := securityOf(h)
	if err != nil {
		return "its access rules could not be read: " + err.Error(), false
	}
	return sddlProblem(sddl), fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0
}

// open opens a file or folder itself, never what a link at that name points
// to.
func open(p *uint16, access uint32) (syscall.Handle, error) {
	return syscall.CreateFile(p, access, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil,
		syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|openReparsePoint, 0)
}

func plainFolder(h syscall.Handle) error {
	var fi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &fi); err != nil {
		return err
	}
	if fi.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errNotPlainFolder
	}
	return nil
}

// securityOf is the owner and access rules of an open file, in SDDL.
func securityOf(h syscall.Handle) (string, error) {
	var sd unsafe.Pointer
	if r, _, _ := procGetSecurity.Call(uintptr(h), seFileObject, ownerInfo|daclInfo, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd))); r != 0 {
		return "", syscall.Errno(r)
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(sd)))
	var s *uint16
	var n uint32
	if r, _, e := procToSDDL.Call(uintptr(sd), 1, ownerInfo|daclInfo, uintptr(unsafe.Pointer(&s)), uintptr(unsafe.Pointer(&n))); r == 0 {
		return "", e
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(s))))
	return syscall.UTF16ToString(unsafe.Slice(s, n)), nil
}

// fromSDDL makes a security descriptor from SDDL; LocalFree frees it.
func fromSDDL(sddl string) (unsafe.Pointer, error) {
	p, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return nil, err
	}
	var sd unsafe.Pointer
	if r, _, e := procFromSDDL.Call(uintptr(unsafe.Pointer(p)), 1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 {
		return nil, e
	}
	return sd, nil
}
