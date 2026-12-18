//go:build darwin

package restoretest

// Time Machine. The test file is left in /Users/Shared, which every Mac has
// and every backup of its data volume holds. tmutil says whether a backup
// disk is set up and where its newest backup is; the copy is read from that
// backup, under the folder of each volume in it:
//
//	/Volumes/.timemachine/<id>/2026-12-18-101500.backup/2026-12-18-101500.backup/
//	    Macintosh HD - Data/Users/Shared/whitehat restore test.txt
//
// (disks of APFS, macOS 11 and later), or, on older disks of HFS+,
//
//	/Volumes/<disk>/Backups.backupdb/<Mac>/2026-12-18-101500/Macintosh HD/Users/Shared/...
//
// /Users/Shared is a folder anyone may write in, with the sticky bit: only
// the owner of a file there may remove or rename it. Someone could leave a
// link at the test file's name; it is removed, never followed, and the new
// file is made only where nothing is (O_EXCL, O_NOFOLLOW). Reading a backup
// needs Full Disk Access, which macOS gives a program only when the person
// says so in System Settings.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// Local is this computer: Time Machine.
func Local() System { return local{} }

type local struct{}

const (
	tmutil    = "/usr/bin/tmutil"
	sharedDir = "/Users/Shared"
	tmTimeout = 2 * time.Minute

	// mostVolumes bounds the folders looked at in a backup.
	mostVolumes = 64
)

var errFDA = errors.New("macOS did not let whitehat read the backup; it needs Full Disk Access: System Settings, Privacy & Security, Full Disk Access, add /opt/whitehat/whitehat")

func (local) Targets(ctx context.Context) ([]Target, error) {
	ds, err := destinations(ctx)
	if err != nil || len(ds) == 0 {
		return nil, err
	}
	var names []string
	for _, d := range ds {
		names = append(names, d.Name)
	}
	t := Target{Kind: TimeMachine, Folder: sharedDir, Backup: strings.Join(names, ", ")}
	if err := sharedFolder(); err != nil {
		t.Skip = err.Error()
	}
	return []Target{t}, nil
}

// destinations are Time Machine's backup disks; none when it has none.
func destinations(ctx context.Context) ([]tmDest, error) {
	out, err := run(ctx, "destinationinfo")
	if strings.Contains(out, "No destinations configured") {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseDestinations(out), nil
}

// sharedFolder says why /Users/Shared is not the folder macOS makes, or nil:
// /Users belongs to root and nobody else may change it, and /Users/Shared
// belongs to root and has the sticky bit if everyone may write in it.
func sharedFolder() error {
	for _, d := range []string{"/Users", sharedDir} {
		var st syscall.Stat_t
		if err := syscall.Lstat(d, &st); err != nil {
			return fmt.Errorf("%s could not be looked at: %v", d, err)
		}
		switch {
		case st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Uid != 0:
			return fmt.Errorf("%s is not the folder macOS makes, so whitehat leaves nothing in it", d)
		case d == "/Users" && st.Mode&0o022 != 0,
			d == sharedDir && st.Mode&0o002 != 0 && st.Mode&syscall.S_ISVTX == 0:
			return fmt.Errorf("anyone may replace what is in %s, so whitehat leaves nothing in it", d)
		}
	}
	return nil
}

// Plant leaves the test file in /Users/Shared.
func (local) Plant(_ context.Context, t Target, content []byte) (string, error) {
	if t.Kind != TimeMachine || t.Folder != sharedDir {
		return "", errors.New("refused: not the folder of the restore test")
	}
	if err := sharedFolder(); err != nil {
		return "", err
	}
	p := sharedDir + "/" + FileName
	var st syscall.Stat_t
	switch err := syscall.Lstat(p, &st); {
	case err == nil && st.Mode&syscall.S_IFMT == syscall.S_IFDIR:
		return "", fmt.Errorf("there is a folder named %q in %s", FileName, sharedDir)
	case err == nil:
		// A file or a link: unlink removes the name, never what it leads to,
		// and never a folder.
		if err := syscall.Unlink(p); err != nil && !errors.Is(err, syscall.ENOENT) {
			return "", fmt.Errorf("the earlier test file could not be removed: %v", err)
		}
	case !errors.Is(err, syscall.ENOENT):
		return "", fmt.Errorf("the earlier test file could not be looked at: %v", err)
	}
	fd, err := syscall.Open(p, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o644)
	if err != nil {
		return "", fmt.Errorf("the test file could not be made: %v", err)
	}
	f := os.NewFile(uintptr(fd), p)
	err = written(f, content)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		// In a folder with the sticky bit only root may take this name away
		// from the file just made, so the name is still that file.
		syscall.Unlink(p)
		return "", err
	}
	return p, nil
}

// written writes the test file, once it is sure that the file is a new plain
// one of root's.
func written(f *os.File, content []byte) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || !ok || s.Nlink != 1 || int(s.Uid) != os.Geteuid() {
		return errors.New("the new test file is not the one whitehat made")
	}
	if err := f.Chmod(0o644); err != nil {
		return err
	}
	_, err = f.Write(content)
	return err
}

// ReadBack reads the test file from Time Machine's newest backup.
func (local) ReadBack(ctx context.Context, t Target, planted string, _ time.Time) ([][]byte, time.Time, error) {
	if t.Kind != TimeMachine || planted != sharedDir+"/"+FileName {
		return nil, time.Time{}, errors.New("refused: not a test file of whitehat's")
	}
	ds, err := destinations(ctx)
	switch {
	case err != nil:
		return nil, time.Time{}, err
	case len(ds) == 0:
		return nil, time.Time{}, errors.New("Time Machine has no backup disk set up now")
	case !reachable(ds):
		return nil, time.Time{}, errors.New("the Time Machine disk is not plugged in now")
	}
	p, err := latest(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	at, _ := tmBackupTime(p, time.Local)
	copies, err := tmCopies(p)
	return copies, at, err
}

// latest is where the newest backup is. -m has tmutil make it readable first
// (macOS 12 and later); older ones do not know -m and are asked without.
func latest(ctx context.Context) (string, error) {
	var last error
	for _, args := range [][]string{{"latestbackup", "-m"}, {"latestbackup"}} {
		out, err := run(ctx, args...)
		if fda(out) || errors.Is(err, fs.ErrPermission) {
			return "", errFDA
		}
		if p := parseLatest(out); err == nil && p != "" {
			return p, nil
		}
		if err == nil {
			err = errors.New("it named no backup")
		}
		last = err
	}
	return "", fmt.Errorf("Time Machine did not say where its newest backup is: %v", last)
}

func fda(out string) bool {
	return strings.Contains(out, "Full Disk Access") || strings.Contains(out, "Operation not permitted")
}

// tmCopies reads the test file from each volume's folder in the backup at
// root, and in the backup's own folder within it (APFS).
func tmCopies(root string) ([][]byte, error) {
	st, err := os.Stat(root)
	switch {
	case errors.Is(err, fs.ErrPermission):
		return nil, errFDA
	case err != nil:
		return nil, fmt.Errorf("the newest backup could not be opened: %v", err)
	case !st.IsDir():
		return nil, errors.New("the newest backup is not a folder")
	}
	vols, err := subfolders(root)
	if err != nil {
		return nil, err
	}
	var copies [][]byte
	for i := 0; i < len(vols) && i < mostVolumes; i++ {
		v := vols[i]
		if backupFolder(v[strings.LastIndexByte(v, '/')+1:]) {
			inner, err := subfolders(v)
			if err != nil {
				return nil, err
			}
			vols = append(vols, inner...)
			continue
		}
		b, err := readShared(v)
		switch {
		case errors.Is(err, errFDA):
			return nil, err
		case err == nil:
			copies = append(copies, b)
		}
	}
	return copies, nil
}

// subfolders are the plain folders in dir, not links.
func subfolders(dir string) ([]string, error) {
	f, err := os.Open(dir)
	if errors.Is(err, fs.ErrPermission) {
		return nil, errFDA
	}
	if err != nil {
		return nil, fmt.Errorf("the newest backup could not be read: %v", err)
	}
	defer f.Close()
	names, err := f.Readdirnames(mostVolumes)
	if errors.Is(err, fs.ErrPermission) {
		return nil, errFDA
	}
	var out []string
	for _, n := range names {
		p := dir + "/" + n
		if st, err := os.Lstat(p); err == nil && st.IsDir() {
			out = append(out, p)
		}
	}
	return out, nil
}

// readShared reads at most 4 KiB of the test file in vol/Users/Shared, when
// each folder on the way is a plain folder and the file a plain file.
func readShared(vol string) ([]byte, error) {
	p := vol
	for _, part := range []string{"Users", "Shared"} {
		p += "/" + part
		st, err := os.Lstat(p)
		if errors.Is(err, fs.ErrPermission) {
			return nil, errFDA
		}
		if err != nil || !st.IsDir() {
			return nil, fs.ErrNotExist
		}
	}
	p += "/" + FileName
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrPermission) {
		return nil, errFDA
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fs.ErrNotExist
	}
	return io.ReadAll(io.LimitReader(f, readMost))
}

// run runs tmutil with fixed arguments, from its fixed path, without a
// shell, once it is sure that only root can change it.
func run(ctx context.Context, args ...string) (string, error) {
	if err := trustedBinary(tmutil); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, tmTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, tmutil, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.WaitDelay = 5 * time.Second
	b, err := cmd.CombinedOutput()
	out := string(b)
	if ctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("tmutil did not answer within %s", tmTimeout)
	}
	if err != nil {
		said := strings.TrimSpace(out)
		if said == "" {
			said = "it said nothing"
		}
		return out, fmt.Errorf("tmutil %s did not work (%v): %s", strings.Join(args, " "), err, cut(said, 200))
	}
	return out, nil
}

// trustedBinary says why the program at path should not be run as root, or
// nil: it must be a plain file (after links) that root owns and only root
// may change.
func trustedBinary(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	switch {
	case !st.Mode().IsRegular():
		return fmt.Errorf("%s is not a plain file, so whitehat does not run it as root", path)
	case !ok || s.Uid != 0 || st.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s could be changed by others than root, so whitehat does not run it as root", path)
	}
	return nil
}
