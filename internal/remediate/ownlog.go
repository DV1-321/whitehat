package remediate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/safefile"
)

// A run with administrator rights keeps its log where only administrators can
// change it (see admindir), one file for each environment folder, and not in
// the environment folder: whoever can write that folder could otherwise say
// what whitehat fixed, and an elevated -undo goes by the log. A run without
// those rights (a fix sent to another host, an update installed as the
// owner) cannot write there and logs in the environment folder as before.
// Whoever reads the log reads both.

// Elevated says whether this run has administrator rights. The command sets
// it; without it every run logs in the environment folder.
var Elevated func() bool

// The folder of that log, how it is made, and what says whether others could
// have written a file in it. Tests put their own here.
var (
	OwnDir     = admindir.Dir
	OwnEnsure  = admindir.Ensure
	OwnProblem = admindir.Problem
	ownLock    = admindir.Lock
	logClock   = time.Now
)

// ahead is how far past now a log entry may be dated and still count: clocks
// differ a little. A later one was not written by a run that has happened.
const ahead = 10 * time.Minute

func elevated() bool { return Elevated != nil && Elevated() }

const (
	holdName = "changes.lock"
	holdMost = time.Minute // longer than a quick change takes
)

// Hold keeps the other runs with administrator rights from changing this
// computer until release is called: the hourly task, the live watch, and a
// person's Fix this or Undo may run side by side. Whoever holds it looks at
// what was taken back, makes the change and writes it down, so that an Undo in
// the same second is either seen or comes after. It is for quick changes; what
// installs updates does without it. A run that cannot have it within a minute
// goes on all the same: a protection is not left off over it.
func Hold(ctx context.Context) (release func()) {
	none := func() {}
	dir := OwnDir()
	if !elevated() || dir == "" || OwnEnsure(dir) != nil {
		return none
	}
	for until := time.Now().Add(holdMost); ; {
		release, err := ownLock(filepath.Join(dir, holdName))
		if err == nil {
			return release
		}
		if !errors.Is(err, admindir.ErrHeld) || time.Now().After(until) {
			return none
		}
		select {
		case <-ctx.Done():
			return none
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// ownLog is the administrators-only log for the environment folder dir, or ""
// when the system does not say where such files go.
func ownLog(dir string) string {
	base := OwnDir()
	if base == "" || dir == "" {
		return ""
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	abs = filepath.Clean(abs)
	if runtime.GOOS == "windows" {
		abs = strings.ToLower(abs)
		base = strings.ToLower(filepath.Clean(base))
	}
	if abs == base {
		// A run without an environment folder already logs here.
		return filepath.Join(OwnDir(), LogName)
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(OwnDir(), "remediation-log-"+hex.EncodeToString(sum[:8])+".jsonl")
}

// LogPath is the file this run writes its changes to for that folder.
func LogPath(dir string) string {
	if own := ownLog(dir); own != "" && elevated() {
		return own
	}
	return filepath.Join(dir, LogName)
}

func appendLog(dir string, e logEntry) {
	if dir == "" {
		return
	}
	path := filepath.Join(dir, LogName)
	if own := ownLog(dir); own != "" && elevated() {
		if OwnEnsure(OwnDir()) != nil {
			return
		}
		path = own
	} else {
		safefile.MkdirAll(dir, 0o750)
	}
	f, err := safefile.Append(path, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(e)
	f.Write(append(b, '\n'))
}

// logRow is one line of a log, and when it was written: never before the line
// above it. An entry is dated with the start of the run that made it, so by
// that date alone a fix made after an undo could seem to come before it.
type logRow struct {
	at   time.Time
	line string
}

// logRows reads the lines of one log. An entry dated after now is left out.
func logRows(b []byte) []logRow {
	var rows []logRow
	var last time.Time
	limit := logClock().Add(ahead)
	for _, line := range strings.Split(string(b), "\n") {
		var e struct {
			At time.Time `json:"at"`
		}
		if strings.TrimSpace(line) == "" || json.Unmarshal([]byte(line), &e) != nil || e.At.After(limit) {
			continue
		}
		if e.At.After(last) {
			last = e.At
		}
		rows = append(rows, logRow{last, line})
	}
	return rows
}

// oldestFirst puts the lines of several logs in the order they were written.
func oldestFirst(rows []logRow) []byte {
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].at.Before(rows[j].at) })
	var sb strings.Builder
	for _, r := range rows {
		sb.WriteString(r.line)
		sb.WriteByte('\n')
	}
	return []byte(sb.String())
}

// readLog gives every entry about the folder dir, oldest first: those an
// elevated run kept where only administrators can change them, and those in
// the folder itself. With ownOnly only the first kind is given: what an
// elevated undo goes by.
func readLog(dir string, ownOnly bool) ([]byte, error) {
	var rows []logRow
	found := false
	if own := ownLog(dir); own != "" {
		if _, err := os.Lstat(own); err == nil && OwnProblem(own) == "" {
			if b, err := os.ReadFile(own); err == nil {
				found = true
				rows = logRows(b)
			}
		}
	}
	if !ownOnly {
		if b, err := os.ReadFile(filepath.Join(dir, LogName)); err == nil {
			found = true
			rows = append(rows, logRows(b)...)
		}
	}
	if !found {
		return nil, os.ErrNotExist
	}
	return oldestFirst(rows), nil
}
