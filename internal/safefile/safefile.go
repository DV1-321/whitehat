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
//
// A second name for a file (a hard link) is no link to look at: the name in
// the folder is a plain file, and it is the other file all the same. So what
// Append and Create opened is looked at once more through its handle, and a
// file with more than one name is refused. The handle is what is written to,
// so nothing can be put in its place between the look and the write.
//
// On Linux and macOS a whitehat that runs as root looks after the folder of a
// person who is not root. There a folder on the way could be swapped for a
// link as well, and what root makes would belong to root, so that the person's
// own whitehat could not write it again. So root enters the folder by handle,
// one part of the path after the other, follows a link only when root made it
// (folder_unix.go), and gives what it makes to the owner of the folder.
//
// On Windows a whitehat with administrator rights does the same for the same
// reason: any program running as the person can swap a folder on the way for
// a junction. It enters the folder by handle from the top of the drive and
// goes through no link at all (folder_windows.go).
package safefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// ErrChanged: the file was changed meanwhile, so it was not replaced (Swap).
var ErrChanged = errors.New("it was changed meanwhile")

// Write replaces path with data.
func Write(path string, data []byte, perm os.FileMode) error {
	return write(path, data, perm, false, nil)
}

// WriteThrough is Write that waits until the disk has the data: for a note
// that must still be there after a power cut.
func WriteThrough(path string, data []byte, perm os.FileMode) error {
	return write(path, data, perm, true, nil)
}

// Swap is Write that asks still, once the data is on the disk and just before
// it takes the place of the file, whether that may go on.
func Swap(path string, data []byte, perm os.FileMode, still func() bool) error {
	return write(path, data, perm, false, still)
}

func write(path string, data []byte, perm os.FileMode, through bool, still func() bool) error {
	d, err := hold(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.close()
	name := filepath.Base(path)
	tmp, err := d.temp(name, data, perm, through)
	if err != nil {
		return err
	}
	if still != nil && !still() {
		d.remove(tmp)
		return ErrChanged
	}
	// On Windows a rename onto a file that another program has open fails,
	// and a file written a moment ago often is open: an antivirus scans it,
	// or whitehat's own page is reading it. That passes in well under a
	// second, so the rename is tried again for a short while before the
	// write counts as failed.
	err = d.rename(tmp, name)
	for wait := 20 * time.Millisecond; err != nil && runtime.GOOS == "windows" && wait <= 640*time.Millisecond; wait *= 2 {
		time.Sleep(wait)
		err = d.rename(tmp, name)
	}
	if err != nil {
		d.remove(tmp)
		return err
	}
	return nil
}

// temp writes data to a new file in the folder and returns its name.
func (d *folder) temp(name string, data []byte, perm os.FileMode, through bool) (string, error) {
	f, tmp, err := d.create(name)
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if err == nil && through {
		err = f.Sync()
	}
	if err == nil {
		err = d.settle(f, tmp, perm)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		d.remove(tmp)
		return "", err
	}
	return tmp, nil
}

// Create opens a new file at path and fails when there is one already.
func Create(path string, perm os.FileMode) (*os.File, error) {
	return open(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
}

// Append opens path for appending, creating it if needed. It refuses when
// something other than a plain file is at that name.
func Append(path string, perm os.FileMode) (*os.File, error) {
	return open(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, perm)
}

func open(path string, flag int, perm os.FileMode) (*os.File, error) {
	d, err := hold(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer d.close()
	f, err := d.open(filepath.Base(path), flag, perm)
	if errors.Is(err, errNotPlain) {
		return nil, fmt.Errorf("%s %w; nothing was written to it", path, err)
	}
	return f, err
}

var errNotPlain = errors.New("is not a plain file")

// errLinked: the file has more than one name, so writing to it here would
// change a file somewhere else.
var errLinked = fmt.Errorf("%w: it has a second name somewhere else (a hard link)", errNotPlain)

// Read reads the file at path, at most most bytes of it. A program that runs
// as root follows no link of somebody else to it: it would read for them what
// they may not.
func Read(path string, most int64) ([]byte, error) {
	b, err := read(path, most)
	if errors.Is(err, errNotPlain) {
		return nil, fmt.Errorf("%s %w", path, err)
	}
	return b, err
}
