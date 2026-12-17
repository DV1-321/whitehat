// Package safefile writes files in folders that other people may be able to
// write to, such as an environment folder on a data drive.
//
// whitehat often runs elevated (a scheduled task, a Fix button, the live
// watch). If it wrote to a fixed name there, someone could plant a link at
// that name first and make the write land on another file. So:
//   - Write puts the data in a new file under a random name, created with
//     O_EXCL so nothing planted there is opened, and renames it into place.
//     A rename replaces a link; it never writes through one.
//   - Append opens a log only when what is at that name is a plain file.
package safefile

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// Temp writes data to a new file next to path and returns its name. The
// caller renames it into place, or removes it.
func Temp(path string, data []byte, perm os.FileMode) (string, error) {
	return temp(path, data, perm, false)
}

func temp(path string, data []byte, perm os.FileMode, through bool) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil && through {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, perm)
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// Write replaces path with data.
func Write(path string, data []byte, perm os.FileMode) error {
	return write(path, data, perm, false)
}

// WriteThrough is Write that waits until the disk has the data: for a note
// that must still be there after a power cut.
func WriteThrough(path string, data []byte, perm os.FileMode) error {
	return write(path, data, perm, true)
}

func write(path string, data []byte, perm os.FileMode, through bool) error {
	tmp, err := temp(path, data, perm, through)
	if err != nil {
		return err
	}
	// On Windows a rename onto a file that another program has open fails,
	// and a file written a moment ago often is open: an antivirus scans it,
	// or whitehat's own page is reading it. That passes in well under a
	// second, so the rename is tried again for a short while before the
	// write counts as failed.
	err = os.Rename(tmp, path)
	for wait := 20 * time.Millisecond; err != nil && runtime.GOOS == "windows" && wait <= 640*time.Millisecond; wait *= 2 {
		time.Sleep(wait)
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// Append opens path for appending, creating it if needed. It refuses when
// something other than a plain file is at that name.
func Append(path string, perm os.FileMode) (*os.File, error) {
	if st, err := os.Lstat(path); err == nil && !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file; nothing was written to it", path)
	}
	return os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, perm)
}
