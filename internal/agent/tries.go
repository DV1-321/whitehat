package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"whitehat/internal/safefile"
)

// Fixes whitehat applies by itself (charter: finding_fixes: alone) are
// followed through: a fix that failed, or after which the finding is still
// open, is tried again, a few hours later and then a day later. After
// MaxTries the finding is the owner's, and the round's list says so. The
// count starts again when the finding has been gone and comes back.
//
// The note is kept in the environment folder. A program running as the owner
// could write it; all it could gain is that whitehat stops trying a fix and
// tells the owner so.

// MaxTries is how often whitehat tries the fix of one finding by itself.
const MaxTries = 3

const triesFile = "fix-tries.json"

// triesAhead is how far past now a try may be dated and still count: clocks
// differ by a few minutes.
const triesAhead = 10 * time.Minute

// Try is what whitehat tried by itself about one finding of one host.
type Try struct {
	Host string    `json:"host"`
	Key  string    `json:"finding"`
	N    int       `json:"tries"`
	Last time.Time `json:"last"`
	// Said is what the fix answered the last time, on one line; the overview
	// shows it on the finding. A host's words, and the note's.
	Said string `json:"said,omitempty"`
}

// saidMax bounds what the note keeps of an answer.
const saidMax = 600

// Tries holds them by host and finding (TryID).
type Tries map[string]Try

// TryID names one finding of one host.
func TryID(host, key string) string { return host + " " + key }

// LoadTries reads the note; none or an unreadable one gives an empty one.
func LoadTries(env string) Tries {
	t := Tries{}
	p := filepath.Join(env, Dir, triesFile)
	if st, err := os.Stat(p); err != nil || st.Size() > 1<<20 {
		return t
	}
	b, err := os.ReadFile(p)
	var list []Try
	if err != nil || json.Unmarshal(b, &list) != nil {
		return t
	}
	for _, x := range list {
		if x.Host != "" && x.Key != "" && x.N > 0 {
			x.Said = clipSaid(x.Said)
			t[TryID(x.Host, x.Key)] = x
		}
	}
	return t
}

// Save writes the note.
func (t Tries) Save(env string) error {
	list := make([]Try, 0, len(t))
	for _, x := range t {
		list = append(list, x)
	}
	b, _ := json.Marshal(list)
	dir := filepath.Join(env, Dir)
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	return safefile.Write(filepath.Join(dir, triesFile), append(b, '\n'), 0o640)
}

// Due reports whether the fix of that finding is to be tried now: at once the
// first time, six hours after the first try, a day after the second, and not
// again after MaxTries. A try dated later than now (beyond the few minutes
// clocks may differ by) says nothing about when the last one was, so the fix
// is due: such a note never keeps whitehat from trying.
func (t Tries) Due(host, key string, now time.Time) bool {
	x := t[TryID(host, key)]
	switch {
	case x.N == 0:
		return true
	case x.N >= MaxTries:
		return false
	case x.Last.After(now.Add(triesAhead)):
		return true
	case x.N == 1:
		return now.Sub(x.Last) >= 6*time.Hour
	}
	return now.Sub(x.Last) >= Day
}

// Tried notes one more try, and what the fix answered.
func (t Tries) Tried(host, key string, now time.Time, said string) {
	x := t[TryID(host, key)]
	x.Host, x.Key, x.Last, x.Said = host, key, now.UTC(), clipSaid(said)
	x.N++
	t[TryID(host, key)] = x
}

// clipSaid keeps an answer to one line of at most saidMax bytes, cut at a
// whole character.
func clipSaid(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= saidMax {
		return s
	}
	cut := saidMax
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// Keep drops what is no longer open: open says so by TryID. It reports
// whether anything was dropped.
func (t Tries) Keep(open map[string]bool) bool {
	dropped := false
	for id := range t {
		if !open[id] {
			delete(t, id)
			dropped = true
		}
	}
	return dropped
}

// Stuck reports whether whitehat has stopped trying that finding.
func (t Tries) Stuck(host, key string) bool { return t[TryID(host, key)].N >= MaxTries }
