//go:build !windows && go1.25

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
	"syscall"
)

// folder is a folder files are written in: by its path for a program with the
// person's own rights, by handle (root is then not nil) for one that runs as
// root.
type folder struct {
	path     string
	root     *os.Root
	uid, gid int // whom the folder belongs to
}

// hold opens a folder to write in.
func hold(dir string) (*folder, error) {
	if os.Geteuid() != 0 {
		return &folder{path: dir}, nil
	}
	return enter(dir, false, 0)
}

// Owner is the number of the account that path belongs to; a link at its end
// is not followed.
func Owner(path string) (uid int, ok bool) {
	st, err := os.Lstat(path)
	if err != nil {
		return 0, false
	}
	uid, _, _ = ownerOf(st)
	return uid, uid >= 0
}

func ownerOf(st os.FileInfo) (uid, gid int, links uint64) {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid), int(s.Gid), uint64(s.Nlink)
	}
	return -1, -1, 0
}

// enter goes to dir from the top of the disk, one folder after the other, and
// holds each by its handle. What lies at a name is looked at, opened and then
// compared, so that swapping it meanwhile leads nowhere. A link is followed
// only when it belongs to root: nobody else can have put it there. With mk,
// folders that are not there are made, for the owner of the one they are in.
func enter(dir string, mk bool, perm os.FileMode) (*folder, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	for range 40 { // each link that is followed starts again from the top
		d, next, err := walk(abs, mk, perm)
		if err != nil || next == "" {
			return d, err
		}
		abs = next
	}
	return nil, fmt.Errorf("%s leads through too many links", dir)
}

func walk(abs string, mk bool, perm os.FileMode) (d *folder, next string, err error) {
	at, err := os.OpenRoot("/")
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if d == nil {
			at.Close()
		}
	}()
	st, err := at.Stat(".")
	if err != nil {
		return nil, "", err
	}
	uid, gid, _ := ownerOf(st)
	parts := strings.Split(strings.Trim(abs, "/"), "/")
	for i, name := range parts {
		if name == "" {
			continue
		}
		made := false
		st, err := at.Lstat(name)
		if mk && errors.Is(err, os.ErrNotExist) {
			if err := at.Mkdir(name, perm); err != nil && !errors.Is(err, os.ErrExist) {
				return nil, "", err
			} else if err == nil {
				made = true
			}
			st, err = at.Lstat(name)
		}
		if err != nil {
			return nil, "", err
		}
		here := "/" + strings.Join(parts[:i+1], "/")
		if st.Mode()&os.ModeSymlink != 0 {
			if who, _, _ := ownerOf(st); who != 0 {
				return nil, "", fmt.Errorf("%s is a link that root did not make, so whitehat does not follow it as root", here)
			}
			to, err := at.Readlink(name)
			if err != nil {
				return nil, "", err
			}
			if !filepath.IsAbs(to) {
				to = "/" + strings.Join(parts[:i], "/") + "/" + to
			}
			return nil, filepath.Join(append([]string{to}, parts[i+1:]...)...), nil
		}
		if !st.IsDir() {
			return nil, "", fmt.Errorf("%s is not a folder", here)
		}
		in, err := at.OpenRoot(name)
		if err != nil {
			return nil, "", err
		}
		got, err := in.Stat(".")
		if err == nil && !os.SameFile(st, got) {
			err = fmt.Errorf("%s was changed while whitehat looked at it", here)
		}
		if err == nil && made && uid > 0 {
			err = giveFolder(in, uid, gid)
			got, _ = in.Stat(".")
		}
		if err != nil {
			in.Close()
			return nil, "", err
		}
		at.Close()
		at = in
		uid, gid, _ = ownerOf(got)
	}
	return &folder{path: abs, root: at, uid: uid, gid: gid}, "", nil
}

// giveFolder gives a folder that root has just made, and that holds nothing
// yet, to the owner of the one it is in.
func giveFolder(r *os.Root, uid, gid int) error {
	f, err := r.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if who, _, _ := ownerOf(st); who != 0 {
		return errors.New("a new folder was changed while whitehat made it")
	}
	if _, err := f.Readdirnames(1); err != io.EOF {
		return errors.New("a new folder is not empty")
	}
	return f.Chown(uid, gid)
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

// settle gives a new file its rights and its owner.
func (d *folder) settle(f *os.File, _ string, perm os.FileMode) error {
	if err := d.give(f); err != nil {
		return err
	}
	return f.Chmod(perm)
}

func (d *folder) give(f *os.File) error {
	if d.root == nil || d.uid <= 0 {
		return nil
	}
	return f.Chown(d.uid, d.gid)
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
		// A link put there after that look is not followed, and what was
		// opened is looked at by its handle.
		f, err := os.OpenFile(p, flag|syscall.O_NOFOLLOW, perm)
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, errNotPlain
		}
		if err != nil {
			return nil, err
		}
		if st, err := f.Stat(); err != nil {
			f.Close()
			return nil, err
		} else if _, _, links := ownerOf(st); !st.Mode().IsRegular() || links > 1 {
			f.Close()
			if st.Mode().IsRegular() {
				return nil, errLinked
			}
			return nil, errNotPlain
		}
		return f, nil
	}
	st, err := d.root.Lstat(name)
	if err != nil && (!errors.Is(err, os.ErrNotExist) || flag&os.O_CREATE == 0) {
		return nil, err
	}
	if fresh := err != nil; fresh {
		// Nothing is there. O_EXCL: what appears meanwhile is not opened.
		f, err := d.root.OpenFile(name, flag|os.O_EXCL, perm)
		if err == nil {
			if err = d.give(f); err != nil {
				f.Close()
			}
		}
		if err != nil {
			return nil, err
		}
		return f, nil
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
	if err := d.plain(st, f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// plain makes sure that f is the plain file that was looked at (st), and that
// it has no second name: in a folder that is not root's, that name could be a
// file of the system.
func (d *folder) plain(st os.FileInfo, f *os.File) error {
	got, err := f.Stat()
	if err != nil {
		return err
	}
	_, _, links := ownerOf(got)
	if !os.SameFile(st, got) || !got.Mode().IsRegular() {
		return errNotPlain
	}
	if links != 1 && d.uid != 0 {
		return errLinked
	}
	return nil
}

// MkdirAll makes dir and the folders above it that are not there. What root
// makes belongs to the owner of the folder it is in.
func MkdirAll(dir string, perm os.FileMode) error {
	if os.Geteuid() != 0 {
		return os.MkdirAll(dir, perm)
	}
	d, err := enter(dir, true, perm)
	if err != nil {
		return err
	}
	d.close()
	return nil
}

func read(path string, most int64) ([]byte, error) {
	if os.Geteuid() != 0 {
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
