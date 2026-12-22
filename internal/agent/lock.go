package agent

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/safefile"
)

// lockFile marks that a round is running in this environment folder. Two
// rounds can be started at the same moment, one by the hourly task and one by
// the check for news; the second one leaves.
const lockFile = "round.lock"

// lockStale is after how long a mark is taken to be left over from a round
// that was stopped before it could remove it, when the mark does not say
// which process made it or that process cannot be told from a running one.
const lockStale = 2 * time.Hour

// alive is processAlive; a test puts its own here.
var alive = processAlive

// Lock marks that a round runs. ok is false when another round holds the
// mark; otherwise release removes it.
//
// The mark names the process that made it. A round that was stopped half-way
// (the computer was switched off, the task was ended) leaves its mark behind;
// the next round sees that no such process runs and goes on, where it used to
// stand aside for two hours.
func Lock(env string, now time.Time) (release func(), ok bool) {
	p := filepath.Join(env, Dir, lockFile)
	if err := safefile.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return func() {}, true // the round itself will say what is wrong with the folder
	}
	for try := 0; try < 2; try++ {
		f, err := safefile.Create(p, 0o640)
		if err == nil {
			f.WriteString(now.UTC().Format(time.RFC3339) + "\n" + strconv.Itoa(os.Getpid()) + "\n")
			f.Close()
			return func() { os.Remove(p) }, true
		}
		st, serr := os.Stat(p)
		if serr != nil || now.Sub(st.ModTime()) < lockStale && !leftOver(p) {
			return nil, false
		}
		os.Remove(p)
	}
	return nil, false
}

// leftOver reports whether the mark at p names a process that no longer
// runs. A mark without a process number (an older whitehat's, or one that is
// being written this moment) is not left over.
func leftOver(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 200))
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) < 2 {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(lines[1]))
	return err == nil && pid > 0 && !alive(pid)
}
