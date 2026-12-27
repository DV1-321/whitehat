// Package turn has the whitehats of one environment folder write a file one
// after the other. The page, a round, the administrator task and a command
// are programs of their own. Each reads the file and writes it anew, and what
// another of them wrote in between would be lost without this.
package turn

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/safefile"
)

// A write takes milliseconds. A mark older than stale was left by a program
// that was stopped in the middle; wait is how long to wait for a mark that is
// not.
const (
	stale = 10 * time.Second
	wait  = 15 * time.Second
)

// Take runs do while the mark at p is this program's. what is what gets
// written, in words, for the message when the turn does not come.
func Take(p, what string, do func() error) error {
	if err := safefile.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	// Every failure is tried again: the mark of another whitehat is in the
	// way for milliseconds, and on Windows a mark that is being deleted
	// answers "access is denied" to both the making and the looking until it
	// is gone. Only a folder that will not take the mark at all, with no mark
	// in it, ends the wait early. One look that finds no mark proves nothing:
	// with many writers the mark of one is often gone between the making
	// that failed and the look. So the wait ends early only when no mark was
	// there for a second of tries on end.
	missing := 0
	for start := time.Now(); ; time.Sleep(40 * time.Millisecond) {
		f, err := safefile.Create(p, 0o600)
		if err == nil {
			f.Close()
			defer os.Remove(p)
			return do()
		}
		st, serr := os.Stat(p)
		waited := time.Since(start)
		if os.IsNotExist(serr) && !os.IsExist(err) {
			missing++
		} else {
			missing = 0
		}
		switch {
		case serr == nil && time.Since(st.ModTime()) > stale:
			os.Remove(p)
		case missing >= 25 && waited > 2*time.Second:
			return fmt.Errorf("%s cannot be written now: %w", what, err)
		case waited > wait:
			return fmt.Errorf("another whitehat has been writing %s for %s; nothing was changed, try again in a moment", what, wait)
		}
	}
}
