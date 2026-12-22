package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"whitehat/internal/health"
	"whitehat/internal/safefile"
	"whitehat/internal/selfcheck"
)

// How a release gets onto this computer. On Windows that is its setup program,
// which is kept and run. On Linux and macOS it is the program itself, taken
// out of the package of the release for this system; whitehat puts it in
// place. Either way the file that is kept has the hash the owner's signed list
// names, and that is checked again just before it is used.

// thisArch is the processor this whitehat was built for; a test puts its own
// here.
var thisArch = runtime.GOARCH

// bySetup reports whether a release comes as a setup program here.
func bySetup() bool { return thisOS == "windows" }

// carrier is what the kept file is called, for people.
func carrier() string {
	if bySetup() {
		return "setup program"
	}
	return "program"
}

// carrierName is the kept file as the signed list of a release names it.
func carrierName(version string) string {
	if bySetup() {
		return selfcheck.SetupName(version)
	}
	return selfcheck.ExeName(thisOS, thisArch)
}

// keptEnd ends the names of the files kept in whitehat's own folder.
func keptEnd() string {
	if bySetup() {
		return ".exe"
	}
	return ".program"
}

// kept is the name of such a file: kind is update, previous or repair.
func kept(kind, version string) string { return kind + "-" + version + keptEnd() }

// asAdminHint says how to give whitehat a command with administrator rights
// on this system.
func asAdminHint(command string) string {
	if thisOS == "windows" {
		return "from a window opened as administrator: whitehat " + command
	}
	exe := installPath()
	if exe == "" {
		exe = "whitehat"
	}
	return "in a terminal: sudo " + exe + " " + command
}

// installPath is where the installed whitehat is, whether or not it is there
// now; a test puts its own here.
var installPath = health.Installed

// putInPlace makes program the installed whitehat, at once or not at all, and
// starts the parts of whitehat that keep running again: they would go on as
// the version before. Linux and macOS. That one of them could not be started
// again is said, and is not a failure of the update: trying it out sees
// whether the live watch runs the new version, and starts it once more when
// it does not; the threat news ends by itself when its program was replaced.
var putInPlace = func(ctx context.Context, program []byte) error {
	dst := installPath()
	if dst == "" {
		return errors.New("whitehat has no place of its own on this system")
	}
	if err := adminEnsure(filepath.Dir(dst)); err != nil {
		return err
	}
	if err := safefile.WriteThrough(dst, program, 0o755); err != nil {
		return err
	}
	relabel(dst)
	if err := restartOwn(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat:", err.Error()+"; trying it out sees to that")
	}
	return nil
}

// relabel marks a program as one the system may start where SELinux decides
// that (Fedora, Red Hat): a new file in /opt is none yet. A failure shows when
// the program is started.
func relabel(path string) {
	if _, err := os.Stat("/sys/fs/selinux/enforce"); err != nil {
		return
	}
	exec.Command("/usr/bin/chcon", "-t", "bin_t", path).Run()
}

// restartOwn starts the tasks of whitehat that keep running again, where they
// are running now.
func restartOwn(ctx context.Context) error {
	tasks, err := listTasks(ctx)
	if err != nil {
		return nil // they cannot be listed: the next round says so
	}
	var failed []string
	for _, name := range []string{health.WatchTask, health.NewsTask} {
		if t, ok := ownTask(tasks, name); ok && strings.EqualFold(t.State, "Running") {
			if err := startTask(ctx, name); err != nil {
				failed = append(failed, name+": "+err.Error())
			}
		}
	}
	if failed != nil {
		return fmt.Errorf("the program is in place, but not everything could be started again: %s", strings.Join(failed, "; "))
	}
	return nil
}

// besideOrInstalled is the file of the version that runs now from which the
// way back can be taken without a download.
func besideOrInstalled() ([]byte, error) {
	exe := installedCopy()
	if exe == "" {
		return nil, os.ErrNotExist
	}
	if bySetup() {
		exe = filepath.Join(filepath.Dir(exe), "whitehat-setup.exe")
	}
	return os.ReadFile(exe)
}
