//go:build windows

package restoretest

// File History. Each account that has it set up keeps its settings in its
// own folder (parse.go says what is read from them), and File History copies
// the account's folders to the backup disk as
//
//	E:\FileHistory\<account>\<computer>\Data\C\Users\<account>\Contacts\
//	    whitehat restore test (2026_12_18 10_15_00 UTC).txt
//
// The test file goes in the account's Contacts folder: File History copies
// it by default, and Windows' ransomware protection (Controlled folder access)
// does not guard it, so the weekly write is never blocked, never shown to the
// person as a blocked change, and never counted among the changes that
// protection would have stopped. Documents is guarded.
//
// The hourly task writes, with administrator rights, in a folder the account
// controls. The account could have made the test file's name a link (to a
// file of the system, say) or Contacts a link to another folder. So nothing
// that is there is ever opened for writing: what is at the name is removed
// (a link itself, never what it leads to) and the new file is made only where
// nothing is, and then the path Windows gives for the open file must still be
// the one in that account's folder, or the file is removed again. Reading the
// copies back is done with the same care: plain files only, and only where
// File History's own folder is, not where a link on the backup disk leads.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"whitehat/internal/winps"
)

// Local is this computer: File History, for each account that has it.
func Local() System { return local{} }

type local struct{}

const (
	testFolder   = "Contacts" // see the top of this file
	profileList  = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	fhSettings   = `AppData\Local\Microsoft\Windows\FileHistory\Configuration`
	settingsMost = 256 << 10
	mostCopies   = 32     // the newest copies that are read
	mostNames    = 200000 // the names looked at in the folder of the copies

	fileReadAttributes = 0x80
	deleteAccess       = 0x10000
	openReparsePoint   = 0x00200000
	shareAll           = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE

	errNoMoreItems = syscall.Errno(259)
)

var (
	kernel32      = syscall.NewLazyDLL("kernel32.dll")
	procFinalPath = kernel32.NewProc("GetFinalPathNameByHandleW")
	procSetInfo   = kernel32.NewProc("SetFileInformationByHandle")

	// userSID: the accounts of people, of this computer (S-1-5-21) or of
	// Microsoft Entra ID (S-1-12-1), not those of Windows' own services.
	userSID = regexp.MustCompile(`^S-1-(5-21|12-1)(-[0-9]+){4}$`)

	errLink      = errors.New("it is a link")
	errNotFolder = errors.New("it is not a folder")
)

func (local) Targets(ctx context.Context) ([]Target, error) {
	homes, err := profiles()
	if err != nil {
		return nil, err
	}
	var out []Target
	seen := map[string]bool{}
	for _, home := range homes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t, ok := fileHistory(home)
		if !ok {
			continue
		}
		if seen[strings.ToLower(t.Account)] {
			t.Account = home // two folders of one name, on two drives
		}
		seen[strings.ToLower(t.Account)] = true
		out = append(out, t)
	}
	return out, nil
}

// profiles are the folders of people's accounts, as the machine's registry
// lists them (HKLM, which only administrators can change).
func profiles() ([]string, error) {
	k, err := openKey(syscall.HKEY_LOCAL_MACHINE, profileList)
	if err != nil {
		return nil, fmt.Errorf("the list of accounts could not be read: %v", err)
	}
	defer syscall.RegCloseKey(k)
	drive := filepath.VolumeName(winps.System32())
	var homes []string
	for i := uint32(0); i < 4096; i++ {
		buf := make([]uint16, 256)
		n := uint32(len(buf))
		err := syscall.RegEnumKeyEx(k, i, &buf[0], &n, nil, nil, nil, nil)
		if errors.Is(err, errNoMoreItems) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the list of accounts could not be read: %v", err)
		}
		sid := syscall.UTF16ToString(buf[:n])
		if !userSID.MatchString(sid) {
			continue
		}
		sk, err := openKey(k, sid)
		if err != nil {
			continue
		}
		raw := regText(sk, "ProfileImagePath")
		syscall.RegCloseKey(sk)
		if home := winClean(withDrive(raw, drive)); home != "" && !isUNC(home) {
			homes = append(homes, home)
		}
	}
	return homes, nil
}

func openKey(root syscall.Handle, path string) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var k syscall.Handle
	err = syscall.RegOpenKeyEx(root, p, 0, syscall.KEY_READ|syscall.KEY_WOW64_64KEY, &k)
	return k, err
}

// regText reads a text value as it is stored; "" when it is not text.
func regText(k syscall.Handle, name string) string {
	nm, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return ""
	}
	var typ uint32
	buf := make([]byte, 1024)
	size := uint32(len(buf))
	if syscall.RegQueryValueEx(k, nm, nil, &typ, &buf[0], &size) != nil || (typ != syscall.REG_SZ && typ != syscall.REG_EXPAND_SZ) || size < 2 || int(size) > len(buf) {
		return ""
	}
	u := make([]uint16, size/2)
	for i := range u {
		u[i] = uint16(buf[2*i]) | uint16(buf[2*i+1])<<8
	}
	return syscall.UTF16ToString(u)
}

// withDrive puts the drive of the Windows folder in place of a leading
// %SystemDrive%, as Windows keeps some profile paths. A path that names any
// other variable is "": the environment is never asked.
func withDrive(s, drive string) string {
	const sd = "%systemdrive%"
	if len(s) >= len(sd) && strings.EqualFold(s[:len(sd)], sd) {
		s = drive + s[len(sd):]
	}
	if strings.Contains(s, "%") {
		return ""
	}
	return s
}

// fileHistory is the account's File History, if it has it set up.
func fileHistory(home string) (Target, bool) {
	t := Target{Kind: FileHistory, Account: winBase(home), Folder: winJoin(home, testFolder), Home: home}
	b, err := settings(home)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Target{}, false // File History was never set up for this account
	case err != nil:
		t.Skip = "File History's settings for this account could not be read: " + clean(err)
		return t, true
	}
	c, err := parseFHConfig(b)
	store := fhStore(c.TargetURL, c.StoreRel)
	switch {
	case err != nil:
		t.Skip = "whitehat could not read File History's settings for this account"
	case c.off():
		return Target{}, false
	case c.network():
		t.Backup = c.TargetURL
		t.Skip = "File History copies to a network folder, which whitehat's task cannot open"
	case store == "":
		t.Skip = "whitehat could not read where File History copies to"
	default:
		t.Backup = store
		t.Skip = c.leftOut(t.Folder)
		there, plain, _ := dirState(t.Folder)
		switch {
		case t.Skip != "":
		case !there:
			t.Skip = "this account has no Contacts folder to leave the test file in"
		case !plain:
			t.Skip = "Contacts is a link to another folder, so whitehat leaves nothing in it"
		}
	}
	return t, true
}

// settings reads File History's settings of the account; Windows keeps two
// copies of them.
func settings(home string) ([]byte, error) {
	var err error
	for _, name := range []string{"Config1.xml", "Config2.xml"} {
		var b []byte
		b, err = readUnder(winJoin(home, fhSettings, name), home, settingsMost)
		if !errors.Is(err, fs.ErrNotExist) {
			return b, err
		}
	}
	return nil, err
}

// readUnder reads a plain file of at most most bytes that is inside home, as
// Windows says once it is open.
func readUnder(path, home string, most int64) ([]byte, error) {
	fHome, err := finalOf(home, false)
	if err != nil {
		return nil, err
	}
	h, err := openPath(path, syscall.GENERIC_READ, shareAll, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|openReparsePoint)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	if err := plainFile(h); err != nil {
		return nil, err
	}
	if fp, err := finalPath(h); err != nil || !within(fp, fHome) {
		return nil, fmt.Errorf("%s leads out of the account's folder", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, most+1))
	if err == nil && int64(len(b)) > most {
		err = fmt.Errorf("%s is too big", path)
	}
	return b, err
}

// Plant leaves the test file in the account's Contacts folder.
func (local) Plant(_ context.Context, t Target, content []byte) (string, error) {
	home := winClean(t.Home)
	docs := winJoin(home, testFolder)
	if t.Kind != FileHistory || home == "" || isUNC(home) || !strings.EqualFold(winClean(t.Folder), docs) {
		return "", errors.New("refused: not the Contacts folder of an account")
	}
	fHome, err := finalOf(home, false)
	if err != nil {
		return "", fmt.Errorf("the account's folder could not be looked at: %v", err)
	}
	fDocs, err := finalOf(docs, true)
	switch {
	case errors.Is(err, errLink):
		return "", errors.New("Contacts is a link to another folder, so whitehat leaves nothing in it")
	case err != nil:
		return "", fmt.Errorf("Contacts could not be looked at: %v", err)
	case !strings.EqualFold(fDocs, winJoin(fHome, testFolder)):
		return "", errors.New("Contacts leads to another folder, so whitehat leaves nothing in it")
	}
	path, want := winJoin(docs, FileName), winJoin(fHome, testFolder, FileName)
	if err := removeOld(path, want); err != nil {
		return "", err
	}
	if err := create(path, want, content); err != nil {
		return "", err
	}
	return path, nil
}

// removeOld removes what is at the test file's name: a file or a link, never
// a folder, and only when Windows says it is at that name in Contacts.
func removeOld(path, want string) error {
	h, err := openPath(path, deleteAccess|fileReadAttributes, shareAll, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|openReparsePoint)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("the earlier test file could not be looked at: %v", err)
	}
	defer syscall.CloseHandle(h)
	var fi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &fi); err != nil {
		return fmt.Errorf("the earlier test file could not be looked at: %v", err)
	}
	if fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 && fi.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		return fmt.Errorf("there is a folder named %q in Contacts", FileName)
	}
	if fp, err := finalPath(h); err != nil || !strings.EqualFold(fp, want) {
		return errors.New("Contacts changed while whitehat looked at it")
	}
	if err := deleteByHandle(h); err != nil {
		return fmt.Errorf("the earlier test file could not be removed: %v", err)
	}
	return nil
}

// create makes the test file where nothing is, and removes it again unless
// Windows says that it is at want, a plain file with one name.
func create(path, want string, content []byte) error {
	h, err := openPath(path, syscall.GENERIC_WRITE|deleteAccess|fileReadAttributes, 0, syscall.CREATE_NEW, syscall.FILE_ATTRIBUTE_NORMAL|openReparsePoint)
	if err != nil {
		return fmt.Errorf("the test file could not be made: %v", err)
	}
	keep := false
	defer func() {
		if !keep {
			deleteByHandle(h)
		}
		syscall.CloseHandle(h)
	}()
	var fi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &fi); err != nil {
		return fmt.Errorf("the new test file could not be looked at: %v", err)
	}
	fp, err := finalPath(h)
	if err != nil || !strings.EqualFold(fp, want) || fi.NumberOfLinks != 1 ||
		fi.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return errors.New("the new test file was not where whitehat made it, so whitehat removed it again")
	}
	for b := content; len(b) > 0; {
		var n uint32
		if err := syscall.WriteFile(h, b, &n, nil); err != nil || n == 0 {
			return fmt.Errorf("the test file could not be written: %v", err)
		}
		b = b[n:]
	}
	keep = true
	return nil
}

// ReadBack reads the copies of the test file from File History's folder on
// the backup disk.
func (local) ReadBack(_ context.Context, t Target, planted string, _ time.Time) ([][]byte, time.Time, error) {
	store, rel := winClean(t.Backup), mirrorRel(planted)
	switch {
	case t.Kind != FileHistory || rel == "" || !strings.EqualFold(winBase(winClean(planted)), FileName):
		return nil, time.Time{}, errors.New("refused: not a test file of whitehat's")
	case store == "":
		return nil, time.Time{}, errors.New("whitehat could not tell where File History copies to")
	case isUNC(store):
		return nil, time.Time{}, errors.New("File History copies to a network folder, which whitehat's task cannot open")
	}
	drive := winHead(store)
	if _, err := os.Stat(drive + `\`); err != nil {
		return nil, time.Time{}, fmt.Errorf("the backup disk %s is not plugged in now", drive)
	}
	found := ""
	for _, s := range []string{store, fhAlt(store)} {
		if s == "" {
			continue
		}
		there, plain, err := dirState(s)
		switch {
		case err != nil:
			return nil, time.Time{}, fmt.Errorf("File History's folder on the backup disk %s could not be opened: %v", drive, err)
		case there && !plain:
			return nil, time.Time{}, fmt.Errorf("File History's folder on the backup disk %s is a link, so whitehat does not read it", drive)
		}
		if there {
			found = s
			break
		}
	}
	if found == "" {
		return nil, time.Time{}, NotYet("the backup disk " + drive + " holds no File History copies for this account yet; if File History has run, this may be another disk")
	}
	at := catalogTime(found)
	copies, newest, err := fhCopies(found, rel)
	if newest.After(at) {
		at = newest
	}
	return copies, at, err
}

// catalogTime is when File History last wrote its catalogue on the backup
// disk, next to the folder of the copies; zero when it is not there.
func catalogTime(store string) time.Time {
	var at time.Time
	for _, n := range []string{"Catalog1.edb", "Catalog2.edb"} {
		st, err := os.Lstat(winJoin(winDir(store), "Configuration", n))
		if err == nil && st.Mode().IsRegular() && st.ModTime().After(at) {
			at = st.ModTime()
		}
	}
	return at
}

type copyName struct {
	name string
	at   time.Time
}

// fhCopies reads the newest copies of the test file under store, and says
// when the newest was made.
func fhCopies(store, rel string) ([][]byte, time.Time, error) {
	fStore, err := finalOf(store, true)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("File History's folder on the backup disk could not be opened: %v", err)
	}
	if !strings.EqualFold(fStore, store) {
		return nil, time.Time{}, errors.New("File History's folder on the backup disk leads elsewhere, so whitehat does not read it")
	}
	mirror := winJoin(store, rel)
	fMirror, err := finalOf(mirror, true)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, time.Time{}, nil // nothing of that folder was copied yet
	case err != nil:
		return nil, time.Time{}, fmt.Errorf("the folder of the copies could not be opened: %v", err)
	case !strings.EqualFold(fMirror, winJoin(fStore, rel)):
		return nil, time.Time{}, errors.New("the folder of the copies on the backup disk leads elsewhere, so whitehat does not read it")
	}
	names, err := copyNames(mirror)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("the folder of the copies could not be read: %v", err)
	}
	var copies [][]byte
	for _, c := range names {
		if b, err := readCopy(winJoin(mirror, c.name), winJoin(fMirror, c.name)); err == nil {
			copies = append(copies, b)
		}
	}
	var newest time.Time
	if len(names) > 0 {
		newest = names[0].at
	}
	return copies, newest, nil
}

// copyNames are the copies of the test file in dir, the newest first.
func copyNames(dir string) ([]copyName, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []copyName
	for seen := 0; seen < mostNames; {
		names, err := f.Readdirnames(1024)
		for _, n := range names {
			if at, ok := copyTime(n); ok {
				out = append(out, copyName{n, at})
			}
		}
		seen += len(names)
		if err == io.EOF || len(names) == 0 {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].at.After(out[j].at) })
	if len(out) > mostCopies {
		out = out[:mostCopies]
	}
	return out, nil
}

// readCopy reads at most 4 KiB of a plain file that Windows says is at want.
func readCopy(path, want string) ([]byte, error) {
	h, err := openPath(path, syscall.GENERIC_READ, shareAll, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|openReparsePoint)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	if err := plainFile(h); err != nil {
		return nil, err
	}
	if fp, err := finalPath(h); err != nil || !strings.EqualFold(fp, want) {
		return nil, errors.New("it leads elsewhere")
	}
	return io.ReadAll(io.LimitReader(f, readMost))
}

// openPath opens a file or folder with CreateFile; flags may hold
// openReparsePoint, which opens a link itself and never what it leads to.
func openPath(path string, access, share, mode, flags uint32) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(long(path))
	if err != nil {
		return syscall.InvalidHandle, err
	}
	return syscall.CreateFile(p, access, share, nil, mode, flags, 0)
}

// long is the form of a long path that Windows opens past 260 characters.
func long(p string) string {
	switch {
	case len(p) < 248:
		return p
	case isUNC(p):
		return `\\?\UNC\` + p[2:]
	}
	return `\\?\` + p
}

// finalOf is the path Windows gives for path once it is open. With noLink,
// path itself must be a plain folder, not a link.
func finalOf(path string, noLink bool) (string, error) {
	flags := uint32(syscall.FILE_FLAG_BACKUP_SEMANTICS)
	if noLink {
		flags |= openReparsePoint
	}
	h, err := openPath(path, fileReadAttributes, shareAll, syscall.OPEN_EXISTING, flags)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	if noLink {
		var fi syscall.ByHandleFileInformation
		if err := syscall.GetFileInformationByHandle(h, &fi); err != nil {
			return "", err
		}
		switch {
		case fi.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0:
			return "", errLink
		case fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0:
			return "", errNotFolder
		}
	}
	return finalPath(h)
}

// finalPath is the path of an open file as Windows gives it, with the drive
// letter, after every link on the way.
func finalPath(h syscall.Handle) (string, error) {
	n := uint32(300)
	for range 3 {
		buf := make([]uint16, n)
		r, _, e := procFinalPath.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(n), 0)
		switch {
		case r == 0:
			return "", e
		case uint32(r) < n:
			return dosPath(syscall.UTF16ToString(buf[:r])), nil
		}
		n = uint32(r) + 1
	}
	return "", errors.New("its path is too long")
}

func dosPath(p string) string {
	switch {
	case strings.HasPrefix(p, `\\?\UNC\`):
		return `\\` + p[len(`\\?\UNC\`):]
	case strings.HasPrefix(p, `\\?\`):
		return p[len(`\\?\`):]
	}
	return p
}

// plainFile says why an open file is not a plain file, or nil.
func plainFile(h syscall.Handle) error {
	var fi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &fi); err != nil {
		return err
	}
	if fi.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return errors.New("it is not a plain file")
	}
	return nil
}

// dirState says whether something is at p, and whether it is a plain folder.
func dirState(p string) (there, plain bool, err error) {
	st, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	a, ok := st.Sys().(*syscall.Win32FileAttributeData)
	return true, ok && a.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 && a.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0, nil
}

// deleteByHandle removes the file or link that h holds open, by the name it
// was opened with: at once, even if another program has it open, and even
// when it is read-only. Windows before 10 (1809) is asked the older way.
func deleteByHandle(h syscall.Handle) error {
	const (
		dispositionInfo   = 4
		dispositionInfoEx = 21
		flagDelete        = 0x1
		flagPosix         = 0x2
		flagReadOnly      = 0x10
	)
	flags := uint32(flagDelete | flagPosix | flagReadOnly)
	if r, _, _ := procSetInfo.Call(uintptr(h), dispositionInfoEx, uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags)); r != 0 {
		return nil
	}
	del := byte(1)
	if r, _, e := procSetInfo.Call(uintptr(h), dispositionInfo, uintptr(unsafe.Pointer(&del)), unsafe.Sizeof(del)); r == 0 {
		return e
	}
	return nil
}
