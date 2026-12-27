package remediate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	logClock   = time.Now
)

// ahead is how far past now a log entry may be dated and still count: clocks
// differ a little. A later one was not written by a run that has happened.
const ahead = 10 * time.Minute

func elevated() bool { return Elevated != nil && Elevated() }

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

// readLog gives every entry about the folder dir, oldest first: those an
// elevated run kept where only administrators can change them, and those in
// the folder itself. An entry dated after now is left out. With ownOnly only
// the first kind is given: what an elevated undo goes by.
func readLog(dir string, ownOnly bool) ([]byte, error) {
	type row struct {
		at   time.Time
		line string
	}
	var rows []row
	limit := logClock().Add(ahead)
	take := func(b []byte) {
		for _, line := range strings.Split(string(b), "\n") {
			var e struct {
				At time.Time `json:"at"`
			}
			if strings.TrimSpace(line) == "" || json.Unmarshal([]byte(line), &e) != nil || e.At.After(limit) {
				continue
			}
			rows = append(rows, row{e.At, line})
		}
	}
	found := false
	if own := ownLog(dir); own != "" {
		if _, err := os.Lstat(own); err == nil && OwnProblem(own) == "" {
			if b, err := os.ReadFile(own); err == nil {
				found = true
				take(b)
			}
		}
	}
	if !ownOnly {
		if b, err := os.ReadFile(filepath.Join(dir, LogName)); err == nil {
			found = true
			take(b)
		}
	}
	if !found {
		return nil, os.ErrNotExist
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].at.Before(rows[j].at) })
	var sb strings.Builder
	for _, r := range rows {
		sb.WriteString(r.line)
		sb.WriteByte('\n')
	}
	return []byte(sb.String()), nil
}
