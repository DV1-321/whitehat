package remediate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// Taken back.
//
// The owner may take back a fix whitehat made: the Undo button, or "whitehat
// fix -undo". That is a decision, and whitehat keeps to it: what was taken
// back it does not do again by itself, on any of the ways it acts alone, and
// "Fix all" leaves it out too. It ends when a person asks for that very fix
// again (Fix this on the finding, or Fix protections), and nothing else ends
// it. An undo that failed changes nothing: the fix still stands, and can be
// taken back again.
//
// Whether a protection of this computer may be put back is decided, in a run
// with administrator rights, by the log only administrators can write (see
// ownlog.go). A program running as the owner can write the other one, and
// must not be able to keep a protection off by claiming that the owner took it
// back. The page goes by the same log for what only such a run changes, so it
// says what whitehat will really do.

// Undone is what the log says about fixes that were taken back.
type Undone struct {
	own, all map[string]word
	kept     bool // this system has a log of its own for administrators
}

// word is the last thing a log says about one change on one host; n is its
// place in the log.
type word struct {
	logEntry
	n int
	// before is how things were before the last fix that took, as its check
	// said ("off for Public"): what a taken-back fix is back to.
	before string
}

// expired is the outcome of a change that ended because its time was up: it
// no longer stands, and nobody took it back.
const expired = "expired"

// failedUndo reports an undo that did not work: what it was to take back
// still stands.
func (e logEntry) failedUndo() bool {
	return e.Action == "undo" && e.Outcome != "undone" && e.Outcome != expired
}

// tookBack reports an undo that somebody asked for and that worked.
func (e logEntry) tookBack() bool { return e.Action == "undo" && e.Outcome == "undone" }

// changed reports whether the entry is about something that was changed. A
// fix that found nothing left to do, and an undo that did not work, are not.
func (e logEntry) changed() bool {
	return !e.failedUndo() && !(e.Action == "fix" && e.Outcome == "already")
}

// was is how things were before a fix of the catalogue that took, as the log
// keeps it ("was: off for Public; ..."), or "".
func (e logEntry) was() string {
	if e.Action != "fix" || e.Outcome != "fixed" {
		return ""
	}
	v, ok := strings.CutPrefix(e.Detail, "was: ")
	if !ok {
		return ""
	}
	v, _, _ = strings.Cut(v, ";")
	return strings.TrimSpace(v)
}

// decides reports whether the entry counts for what was taken back: an undo
// that worked, or a fix a person asked for or whitehat made. That a run nobody
// asked for found nothing to do ends no taking back.
func (e logEntry) decides() bool {
	return !e.failedUndo() && !(e.Action == "fix" && e.Outcome == "already" && e.Mode == ModeAlone)
}

func logKey(where, id, target string) string { return where + "\x00" + id + "\x00" + target }

// lastWords reads the last entry about each change on each host. keep says
// which entries count.
func lastWords(b []byte, keep func(logEntry) bool) map[string]word {
	out := map[string]word{}
	for n, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) != nil || (e.Action != "fix" && e.Action != "undo") || !keep(e) {
			continue
		}
		k := logKey(e.Where, e.ID, e.Target)
		w := word{logEntry: e, n: n, before: e.was()}
		if e.Action == "undo" {
			if w.before = e.Was; w.before == "" {
				w.before = out[k].before
			}
		}
		out[k] = w
	}
	return out
}

// LoadUndone reads which fixes were taken back, from the log of dir.
func LoadUndone(dir string) Undone {
	read := func(ownOnly bool) map[string]word {
		b, err := readLog(dir, ownOnly)
		if err != nil {
			return nil
		}
		return lastWords(b, logEntry.decides)
	}
	return Undone{own: read(true), all: read(false), kept: ownLog(dir) != ""}
}

// At says when the owner took back that fix on that host, for showing it.
// here: the host is the computer the log is on. What only a run with
// administrator rights changes there is shown by the log such a run goes by:
// the page must not call a protection taken back that whitehat puts back.
func (u Undone) At(here bool, where, kind, target string) (time.Time, bool) {
	words := u.all
	if here && u.kept && !runsAsYou(kind, target) {
		words = u.own
	}
	return takenBack(words, here, where, kind, target)
}

// NativeAsYou says whether a fix whitehat makes with its own code runs as the
// person, without administrator rights; the fix package sets it (see
// NativeTitle).
var NativeAsYou func(kind string) bool

// runsAsYou reports whether a fix runs as the person, so that the log only
// administrators can write does not have it.
func runsAsYou(kind, target string) bool {
	if kind == "control" {
		for _, c := range Controls {
			if c.ID == target {
				return c.You
			}
		}
		return false
	}
	return AsYou(kind) || (NativeAsYou != nil && NativeAsYou(kind))
}

// Leaves says when the owner took back that fix on that host, for a run that
// would make it again. here: the change would be made to the computer this
// runs on; then a run with administrator rights believes only its own log.
func (u Undone) Leaves(here bool, where, kind, target string) (time.Time, bool) {
	w, ok := u.leaves(here, where, kind, target)
	return w.At, ok
}

func (u Undone) leaves(here bool, where, kind, target string) (word, bool) {
	words := u.all
	if here && elevated() {
		words = u.own
	}
	return takenWord(words, here, where, kind, target)
}

func takenBack(words map[string]word, here bool, where, kind, target string) (time.Time, bool) {
	w, ok := takenWord(words, here, where, kind, target)
	return w.At, ok
}

// TookBack says that a fix was taken back, for the lists of what whitehat
// leaves alone.
func TookBack(at time.Time) string {
	return "you took whitehat's fix of it back on " + at.Local().Format("2006-01-02")
}

// takenWord: an entry that names no host is about the computer the log is on
// (here).
func takenWord(words map[string]word, here bool, where, kind, target string) (word, bool) {
	id, tg := kind, target
	if kind == "control" {
		id, tg = target, ""
	}
	w, ok := words[logKey(where, id, tg)]
	if x, found := words[logKey("", id, tg)]; here && found && (!ok || x.n > w.n) {
		w, ok = x, true
	}
	if !ok || !w.tookBack() {
		return word{}, false
	}
	return w, true
}

// ID names a fix that stands, for the button that takes it back and for
// "whitehat fix -undo -id": it says nothing about the fix, and only finds it
// in the log again.
func (m Made) ID() string {
	sum := sha256.Sum256([]byte(logKey(m.Host, m.Kind, m.Target)))
	return hex.EncodeToString(sum[:8])
}
