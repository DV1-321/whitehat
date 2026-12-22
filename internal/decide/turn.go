package decide

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/safefile"
)

// turnFile marks that one whitehat is writing the file of answers. The page,
// a round and a command can each write it, as separate programs: taking an
// answer back reads the file and writes it anew, and an answer another of
// them added in between would be lost without this.
const turnFile = "decisions.lock"

// A write takes milliseconds. A mark older than turnStale was left by a
// program that was stopped in the middle; turnWait is how long to wait for a
// mark that is not.
const (
	turnStale = 10 * time.Second
	turnWait  = 15 * time.Second
)

// inTurn runs do while no other whitehat writes the answers of env.
func inTurn(env string, do func() error) error {
	p := filepath.Join(env, Dir, turnFile)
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
		case serr == nil && time.Since(st.ModTime()) > turnStale:
			os.Remove(p)
		case missing >= 25 && waited > 2*time.Second:
			return fmt.Errorf("the answers cannot be written now: %w", err)
		case waited > turnWait:
			return fmt.Errorf("another whitehat has been writing the answers for %s; nothing was changed, try again in a moment", turnWait)
		}
	}
}
