//go:build !windows

package isolate

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// On Linux and macOS the page gets root's rights through sudo, in the terminal
// window whitehat was opened from: that is where the password is asked for and
// where the command says what it does, as a window of its own does on Windows.
// The password is asked for every time, also when sudo would still remember
// it: it is the person's last say about something a page in a browser asked
// for.

var (
	// one command at a time has the terminal.
	terminal sync.Mutex
	asking   atomic.Bool
	// What a test puts its own in place of.
	openTerminal = ownTerminal
	isRoot       = func() bool { return os.Geteuid() == 0 }
	findSudo     = sudoPath
)

// Asking reports whether a command with root's rights has the terminal now.
// Ctrl+C there is meant for that command, not for the page.
func Asking() bool { return asking.Load() }

// Elevate starts this program again with root's rights and does not wait for
// its end.
func Elevate(exe string, args []string) error {
	_, err := ElevateWait(exe, args)
	return err
}

// ElevateWait is Elevate for a caller that wants to know when the program has
// ended: the returned function waits for that.
func ElevateWait(exe string, args []string) (func(), error) {
	// In this terminal there is no window of its own to keep open.
	args = slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "-pause" })
	cmd, err := Sudo(exe, args, "-k")
	if err != nil {
		return nil, err
	}
	tty, err := openTerminal()
	if err != nil {
		return nil, fmt.Errorf("%w. Run this yourself in a terminal: sudo %s", err, CommandLine(exe, args))
	}
	if !terminal.TryLock() {
		tty.Close()
		return nil, errors.New("the window whitehat was opened from is still busy with what this page asked for before. Finish that there first, or press Ctrl+C there to stop it")
	}
	asking.Store(true)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	fmt.Fprintf(tty, "\nwhitehat: the page asks for root's rights, to run:\n  %s\nType your password to let it. Ctrl+C stops it, and the page stays.\n", CommandLine(exe, args))
	done := make(chan struct{})
	if err = cmd.Start(); err == nil {
		go func() {
			cmd.Wait()
			fmt.Fprintln(tty, "whitehat: that has ended. Go on in the page.")
			free(tty)
			close(done)
		}()
		return func() { <-done }, nil
	}
	free(tty)
	return nil, err
}

func free(tty *os.File) {
	tty.Close()
	asking.Store(false)
	terminal.Unlock()
}

// Sudo is the command that starts exe with root's rights: sudo with options,
// or exe itself where this is root already.
func Sudo(exe string, args []string, options ...string) (*exec.Cmd, error) {
	if isRoot() {
		return exec.Command(exe, args...), nil
	}
	sudo := findSudo()
	if sudo == "" {
		return nil, errors.New("this needs root's rights, and there is no sudo here. Become root (su -) and run: " + CommandLine(exe, args))
	}
	return exec.Command(sudo, append(append(options, "--", exe), args...)...), nil
}

// sudoPath is where sudo is: one only root can have put there, whatever PATH
// says.
func sudoPath() string {
	for _, p := range []string{"/usr/bin/sudo", "/bin/sudo", "/run/wrappers/bin/sudo"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

var plainArg = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// CommandLine is the command as a person types it in a shell.
func CommandLine(exe string, args []string) string {
	out := make([]string, 0, len(args)+1)
	for _, a := range append([]string{exe}, args...) {
		if !plainArg.MatchString(a) {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		out = append(out, a)
	}
	return strings.Join(out, " ")
}

// ownTerminal opens the terminal this program was started from, when it is in
// the foreground there. In the background, asking for a password would stop
// the page itself.
func ownTerminal() (*os.File, error) {
	none := errors.New("this page was not opened from a terminal window, so there is nowhere to ask for your password")
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, none
	}
	var front int32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, tty.Fd(), syscall.TIOCGPGRP, uintptr(unsafe.Pointer(&front))); e != 0 || int(front) != syscall.Getpgrp() {
		tty.Close()
		return nil, none
	}
	return tty, nil
}
