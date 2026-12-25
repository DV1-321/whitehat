//go:build go1.25

package safefile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// folder is a folder files are written in: by its path for a program with the
// person's own rights, by handle (root is then not nil) for one that runs
// with administrator rights.
//
// The environment folder is the person's own, so any program running as that
// person can swap a folder on the way to it for a link (a junction needs no
// special right) and lead a write made with administrator rights to a folder
// of Windows. So such a whitehat enters the folder from the top of the drive,
// one part of the path after the other, each held by its handle, and goes
// through no link at all.
type folder struct {
	path string
	root *os.Root
}

// elevated reports whether this program runs with administrator rights (or
// as SYSTEM). A test puts another answer here.
var elevated = sync.OnceValue(func() bool {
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

// local reports whether abs is on a drive with a letter. A folder on another
// computer (\\server\share) is kept by that computer's rules, and is written
// by its path.
func local(abs string) bool {
	v := filepath.VolumeName(abs)
	return len(v) == 2 && v[1] == ':'
}

// hold opens a folder to write in.
func hold(dir string) (*folder, error) {
	if !elevated() {
		return &folder{path: dir}, nil
	}
	return enter(dir, false, 0)
}

// enter goes to dir from the top of its drive and holds each folder by its
// handle. What lies at a name is looked at, opened and then compared, so that
// swapping it meanwhile leads nowhere. With mk, folders that are not there
// are made.
func enter(dir string, mk bool, perm os.FileMode) (d *folder, err error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if !local(abs) {
		if mk {
			if err := os.MkdirAll(abs, perm); err != nil {
				return nil, err
			}
		}
		return &folder{path: abs}, nil
	}
	top := filepath.VolumeName(abs) + `\`
	at, err := os.OpenRoot(top)
	if err != nil {
		return nil, err
	}
	defer func() {
		if d == nil {
			at.Close()
		}
	}()
	parts := strings.Split(strings.Trim(abs[len(top):], `\`), `\`)
	for i, name := range parts {
		if name == "" {
			continue
		}
		st, err := at.Lstat(name)
		if mk && errors.Is(err, os.ErrNotExist) {
			if err := at.Mkdir(name, perm); err != nil && !errors.Is(err, os.ErrExist) {
				return nil, err
			}
			st, err = at.Lstat(name)
		}
		if err != nil {
			return nil, err
		}
		here := top + strings.Join(parts[:i+1], `\`)
		if !st.IsDir() {
			// A junction or a symbolic link is no folder to Lstat.
			if st.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				return nil, fmt.Errorf("%s is a link to another folder, and with administrator rights whitehat does not write through a link (anyone could have put it there). Use the folder it leads to as your environment folder", here)
			}
			return nil, fmt.Errorf("%s is not a folder", here)
		}
		in, err := at.OpenRoot(name)
		if err != nil {
			return nil, err
		}
		got, err := in.Stat(".")
		if err == nil && !os.SameFile(st, got) {
			err = fmt.Errorf("%s was changed while whitehat looked at it", here)
		}
		if err != nil {
			in.Close()
			return nil, err
		}
		at.Close()
		at = in
	}
	return &folder{path: abs, root: at}, nil
}

func (d *folder) close() {
	if d.root != nil {
		d.root.Close()
	}
}

func (d *folder) create(name string) (*os.File, string, error) {
	if d.root == nil {
		f, err := os.CreateTemp(d.path, "."+name+".*.tmp")
		if err != nil {
			return nil, "", err
		}
		return f, filepath.Base(f.Name()), nil
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return nil, "", err
	}
	tmp := "." + name + "." + hex.EncodeToString(b) + ".tmp"
	f, err := d.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	return f, tmp, err
}

// settle gives a new file its rights.
func (d *folder) settle(f *os.File, _ string, perm os.FileMode) error {
	if d.root == nil {
		return os.Chmod(f.Name(), perm)
	}
	return f.Chmod(perm)
}

func (d *folder) rename(from, to string) error {
	if d.root == nil {
		return os.Rename(filepath.Join(d.path, from), filepath.Join(d.path, to))
	}
	return d.root.Rename(from, to)
}

func (d *folder) remove(name string) {
	if d.root == nil {
		os.Remove(filepath.Join(d.path, name))
		return
	}
	d.root.Remove(name)
}

func (d *folder) open(name string, flag int, perm os.FileMode) (*os.File, error) {
	if d.root == nil {
		p := filepath.Join(d.path, name)
		if st, err := os.Lstat(p); err == nil && !st.Mode().IsRegular() && flag&os.O_EXCL == 0 {
			return nil, errNotPlain
		}
		// A link put there after that look is opened itself, not what it
		// points to, and single then refuses it.
		f, err := os.OpenFile(p, flag|syscall.FILE_FLAG_OPEN_REPARSE_POINT, perm)
		if err != nil {
			return nil, err
		}
		if err := single(f); err != nil {
			f.Close()
			return nil, err
		}
		return f, nil
	}
	st, err := d.root.Lstat(name)
	if err != nil && (!errors.Is(err, os.ErrNotExist) || flag&os.O_CREATE == 0) {
		return nil, err
	}
	if err != nil {
		// Nothing is there. O_EXCL: what appears meanwhile is not opened.
		return d.root.OpenFile(name, flag|os.O_EXCL, perm)
	}
	if flag&os.O_EXCL != 0 {
		return nil, &os.PathError{Op: "open", Path: filepath.Join(d.path, name), Err: os.ErrExist}
	}
	if !st.Mode().IsRegular() {
		return nil, errNotPlain
	}
	f, err := d.root.OpenFile(name, flag&^os.O_CREATE, perm)
	if err != nil {
		return nil, err
	}
	// The file that was opened is the plain one that was looked at.
	if got, err := f.Stat(); err != nil || !os.SameFile(st, got) || !got.Mode().IsRegular() {
		f.Close()
		return nil, errNotPlain
	}
	if err := single(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// single makes sure, by its handle, that the open file is a plain file with
// one name. A file with a second name (a hard link, which is no link to
// Lstat) could be a file somewhere else, which whoever made that name may not
// change themselves.
func single(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errNotPlain
	}
	var fi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &fi); err != nil {
		return err
	}
	if fi.NumberOfLinks > 1 {
		return errLinked
	}
	return nil
}

// MkdirAll makes dir and the folders above it that are not there.
func MkdirAll(dir string, perm os.FileMode) error {
	if !elevated() {
		return os.MkdirAll(dir, perm)
	}
	d, err := enter(dir, true, perm)
	if err != nil {
		return err
	}
	d.close()
	return nil
}

// Owner is for Linux and macOS: Windows gives accounts no number.
func Owner(string) (uid int, ok bool) { return 0, false }

func read(path string, most int64) ([]byte, error) {
	if !elevated() {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, most))
	}
	d, err := hold(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer d.close()
	f, err := d.open(filepath.Base(path), os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, most))
}
