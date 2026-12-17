package safefile

import (
	"io"
	"os"
	"path/filepath"
)

// folder is a folder files are written in, by its path.
type folder struct{ path string }

func hold(dir string) (*folder, error) { return &folder{dir}, nil }

func (d *folder) close() {}

func (d *folder) create(name string) (*os.File, string, error) {
	f, err := os.CreateTemp(d.path, "."+name+".*.tmp")
	if err != nil {
		return nil, "", err
	}
	return f, filepath.Base(f.Name()), nil
}

// settle gives a new file its rights.
func (d *folder) settle(f *os.File, _ string, perm os.FileMode) error {
	return os.Chmod(f.Name(), perm)
}

func (d *folder) rename(from, to string) error {
	return os.Rename(filepath.Join(d.path, from), filepath.Join(d.path, to))
}

func (d *folder) remove(name string) { os.Remove(filepath.Join(d.path, name)) }

func (d *folder) open(name string, flag int, perm os.FileMode) (*os.File, error) {
	p := filepath.Join(d.path, name)
	if st, err := os.Lstat(p); err == nil && !st.Mode().IsRegular() && flag&os.O_EXCL == 0 {
		return nil, errNotPlain
	}
	return os.OpenFile(p, flag, perm)
}

// MkdirAll makes dir and the folders above it that are not there.
func MkdirAll(dir string, perm os.FileMode) error { return os.MkdirAll(dir, perm) }

// Owner is for Linux and macOS: Windows gives accounts no number.
func Owner(string) (uid int, ok bool) { return 0, false }

func read(path string, most int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, most))
}
