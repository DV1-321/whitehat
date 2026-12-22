//go:build !windows

package hidden

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

// Input stops the terminal from showing what is typed, with the system's
// own stty. hidden is false when that did not work (the input is a pipe).
//
// The setting belongs to the terminal, not to this program, so it outlives
// it: a person who presses Ctrl+C at the question would be left with a
// terminal that shows nothing they type. Until restore, a signal that ends
// the program switches the showing back on first.
func Input() (restore func(), hidden bool) {
	run := func(arg string) error {
		c := exec.Command("/bin/stty", arg)
		c.Stdin = os.Stdin
		return c.Run()
	}
	if run("-echo") != nil {
		return func() {}, false
	}
	ended := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(ended, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		select {
		case s := <-ended:
			run("echo")
			os.Stderr.WriteString("\n")
			code := 1
			if n, ok := s.(syscall.Signal); ok {
				code = 128 + int(n) // what a shell reports for a program ended by that signal
			}
			os.Exit(code)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(ended)
		close(done)
		run("echo")
	}, true
}
