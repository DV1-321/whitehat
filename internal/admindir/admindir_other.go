//go:build !windows

package admindir

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Ensure makes dir, owned by root and changed by nobody else, or says why
// it is not. It needs root.
func Ensure(dir string) error {
	_, err := os.Lstat(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if os.IsNotExist(err) {
		// Everybody may read it, whatever sudo was told about new files.
		if err := os.Chmod(dir, 0o755); err != nil {
			return err
		}
	}
	if why := Problem(dir); why != "" {
		return fmt.Errorf("%s: %s", dir, why)
	}
	return nil
}

// EnsurePrivate is Ensure for a folder that nobody but root may read.
func EnsurePrivate(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	if err := Ensure(dir); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("%s: %w: %v", dir, errNotPrivate, err)
	}
	return nil
}

// Problem says why someone other than root could change path, or "": it is
// not a link, it belongs to root, and neither its group nor others may
// write it. For a file, its folder must be one such too.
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

func one(path string) (string, bool) {
	st, err := os.Lstat(path)
	if err != nil {
		return "it could not be looked at: " + err.Error(), false
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return "it is a link", false
	}
	if s, ok := st.Sys().(*syscall.Stat_t); !ok || s.Uid != 0 {
		return "it does not belong to root", false
	}
	if st.Mode().Perm()&0o022 != 0 {
		return "others than root may change it", false
	}
	return "", st.IsDir()
}
