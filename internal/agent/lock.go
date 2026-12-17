package agent

import (
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/safefile"
)

// lockFile marks that a round is running in this environment folder. Two
// rounds can be started at the same moment, one by the hourly task and one by
// the check for news; the second one leaves.
const lockFile = "round.lock"

// lockStale is after how long a mark is taken to be left over from a round
// that was stopped before it could remove it.
const lockStale = 2 * time.Hour

// Lock marks that a round runs. ok is false when another round holds the
// mark; otherwise release removes it.
func Lock(env string, now time.Time) (release func(), ok bool) {
	p := filepath.Join(env, Dir, lockFile)
	if err := safefile.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return func() {}, true // the round itself will say what is wrong with the folder
	}
	for try := 0; try < 2; try++ {
		f, err := safefile.Create(p, 0o640)
		if err == nil {
			f.WriteString(now.UTC().Format(time.RFC3339) + "\n")
			f.Close()
			return func() { os.Remove(p) }, true
		}
		st, serr := os.Stat(p)
		if serr != nil || now.Sub(st.ModTime()) < lockStale {
			return nil, false
		}
		os.Remove(p)
	}
	return nil, false
}
