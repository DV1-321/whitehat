// Package progress keeps the note of one fix while it runs, so the overview
// page can show a progress bar: which step it is on, whether the person has
// to do something (approve the Windows prompt), and how it ended.
//
// The page writes the note when a fix is asked for; "whitehat fix" moves it
// on as it works, also when it runs elevated in a window of its own. The note
// only reports. Nothing reads it to decide what to do.
package progress

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/safefile"
)

// Name is the file in the environment folder.
const Name = "progress.json"

// Stale is how long a note may go without news before the page takes the fix
// for stopped. Installing updates on a slow computer can take long, so this
// is generous.
const Stale = 3 * time.Hour

// Quiet is how long a fix at work may go without news. The longest change
// whitehat makes is stopped after 50 minutes, so one that was not heard from
// for longer has most likely ended without saying so.
const Quiet = time.Hour

// Shown is how long the page shows how a fix ended, unless closed earlier.
const Shown = 30 * time.Minute

// The steps, in words. A fix on this computer starts with Approve; one on
// another host over SSH does not.
const (
	Approve = "Approve"
	Fix     = "Fix"
	Check   = "Check"
)

// How a fix ended.
const (
	Fixed     = "fixed"     // checked again: the problem is gone
	Part      = "part"      // the change was made, and the problem is still there
	Unchecked = "unchecked" // the change was made; checking again did not happen
	Failed    = "failed"    // the change did not work, or the run broke off
	Refused   = "refused"   // nothing was done: the Windows prompt was refused
	Undone    = "undone"    // a fix was taken back
)

// undoKey starts the key of a note about taking a fix back.
const undoKey = "undo/"

// UndoKey is the key of the note about taking back the fix that id names.
func UndoKey(id string) string { return undoKey + id }

// Undoing reports whether the note is about taking a fix back.
func (n Note) Undoing() bool { return strings.HasPrefix(n.Key, undoKey) }

// Note is one fix.
type Note struct {
	Title   string    `json:"title"`         // the problem being fixed, in words
	Host    string    `json:"host"`          // where
	Key     string    `json:"key,omitempty"` // the finding
	Steps   []string  `json:"steps"`
	Step    int       `json:"step"`           // the current one, from 0
	Part    int       `json:"part,omitempty"` // within Fix: how many items are done
	Parts   int       `json:"parts,omitempty"`
	Doing   string    `json:"doing,omitempty"` // what happens now, in one line
	Act     string    `json:"act,omitempty"`   // what the person has to do now
	Started time.Time `json:"started"`
	// Since is when the current step, or the current item of it, began. The
	// bar moves on from there while the step runs.
	Since time.Time `json:"since,omitempty"`
	// Usual is how long that step or item took on earlier runs for the same
	// finding, when whitehat has timed one. The bar and the page go by it.
	Usual   time.Duration `json:"usual,omitempty"`
	Updated time.Time     `json:"updated"`
	Ended   time.Time     `json:"ended,omitempty"`
	Outcome string        `json:"outcome,omitempty"`
	Result  string        `json:"result,omitempty"` // how it ended, in one line
	Log     string        `json:"log,omitempty"`    // the details, shown only on request
	// Gone and Still count the problems of a run that fixes several at once
	// (whitehat fix -all), which may be carried out by two programs in turn.
	Gone  int `json:"gone,omitempty"`
	Still int `json:"still,omitempty"`
}

// Load reads the note; false when there is none.
func Load(env string) (Note, bool) {
	var n Note
	b, err := os.ReadFile(filepath.Join(env, Name))
	if err != nil || json.Unmarshal(b, &n) != nil || n.Started.IsZero() || len(n.Steps) == 0 || n.Step < 0 || n.Step >= len(n.Steps) {
		return Note{}, false
	}
	return n, true
}

// Save writes the note.
func Save(env string, n Note) error {
	b, err := json.MarshalIndent(n, "", " ")
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(env, Name), b, 0o640)
}

// Clear removes the note.
func Clear(env string) error {
	err := os.Remove(filepath.Join(env, Name))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Running reports whether the fix has not ended and was heard from lately.
func (n Note) Running(now time.Time) bool {
	return n.Ended.IsZero() && now.Sub(n.Updated) < Stale
}

// AtWork is Running for what should not go on for hours because a fix broke
// off without a word: keeping an open page signed in.
func (n Note) AtWork(now time.Time) bool {
	return n.Ended.IsZero() && now.Sub(n.Updated) < Quiet
}

// Stopped reports whether the fix went quiet without ending.
func (n Note) Stopped(now time.Time) bool {
	return n.Ended.IsZero() && now.Sub(n.Updated) >= Stale
}

// Shows reports whether the page still shows the note.
func (n Note) Shows(now time.Time) bool {
	return n.Ended.IsZero() || now.Sub(n.Ended) < Shown
}

// weight is the share of the bar each step gets: about how long it takes
// next to the others. Reading the computer again is most of a fix.
var weight = map[string]float64{Approve: 1, Fix: 3, Check: 6}

// usual is about how long one step, or one item of it, takes. Nothing waits
// for it: it only sets how fast the bar moves while the step runs.
var usual = map[string]time.Duration{Fix: 40 * time.Second, Check: 2 * time.Minute}

// Percent is how far the fix had come when it was last heard from.
func (n Note) Percent() int { return n.PercentAt(n.Updated) }

// PercentAt is how far the fix has come at now, for the bar. Within a step
// the bar keeps moving with the time the step has run, quickly at first and
// then slower, so that a step that takes minutes does not look stuck; it
// never reaches the end of the step before the step is over.
func (n Note) PercentAt(now time.Time) int {
	if !n.Ended.IsZero() {
		return 100
	}
	if len(n.Steps) == 0 || n.Step < 0 || n.Step >= len(n.Steps) {
		return 0
	}
	var total, before, cur float64
	for i, s := range n.Steps {
		w := weight[s]
		if w == 0 {
			w = 1
		}
		total += w
		switch {
		case i < n.Step:
			before += w
		case i == n.Step:
			cur = w
		}
	}
	// How far the step, or its current item, has come. Waiting for the
	// person has no usual time: the bar stays in the middle of that step.
	moved := 0.5
	run := now.Sub(n.Since)
	switch u := usual[n.Steps[n.Step]]; {
	case n.Since.IsZero() || u == 0:
	case run <= 0:
		moved = 0
	case n.Usual > 0:
		// This step was timed here before: the bar moves evenly through
		// nine tenths of it in that time, and slowly from there when this
		// run takes longer.
		if e := n.Usual.Seconds(); run.Seconds() < e {
			moved = 0.9 * run.Seconds() / e
		} else {
			moved = 0.9 + 0.1*(1-math.Exp(-(run.Seconds()-e)/e))
		}
	default:
		moved = 1 - math.Exp(-run.Seconds()/u.Seconds())
	}
	within := moved
	if n.Parts > 0 {
		within = (float64(n.Part) + moved) / float64(n.Parts)
	}
	p := int((before + within*cur) / total * 100)
	switch {
	case p < 5:
		return 5
	case p > 95:
		return 95
	}
	return p
}

// Tracker moves one note on. A nil Tracker does nothing, so a fix started
// from a terminal without a note runs the same way.
type Tracker struct {
	env string
	n   Note
	now func() time.Time
}

// Open takes up the note the page wrote for this fix. Without one (a fix
// started from a terminal) it starts a note of its own.
func Open(env, title, host, key string, steps []string) *Tracker {
	t := &Tracker{env: env, now: func() time.Time { return time.Now().UTC() }}
	if n, ok := Load(env); ok && n.Ended.IsZero() && n.Key == key {
		t.n = n
		return t
	}
	now := t.now()
	t.n = Note{Title: title, Host: host, Key: key, Steps: steps, Started: now, Updated: now, Since: now}
	t.save()
	return t
}

func (t *Tracker) save() {
	t.n.Updated = t.now()
	if err := Save(t.env, t.n); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note the progress:", err)
	}
}

// At moves to a step by name and says what happens now. The person has
// nothing more to do.
func (t *Tracker) At(step, doing string) {
	if t == nil || !t.n.Ended.IsZero() {
		return
	}
	t.took()
	for i, s := range t.n.Steps {
		if s == step {
			t.n.Step = i
		}
	}
	t.n.Doing, t.n.Act, t.n.Part, t.n.Parts, t.n.Since = doing, "", 0, 0, t.now()
	t.n.Usual = expected(t.env, t.n)
	t.save()
}

// Item says which of several items of the current step is under way.
func (t *Tracker) Item(i, of int, doing string) {
	if t == nil || !t.n.Ended.IsZero() {
		return
	}
	changed := i != t.n.Part || of != t.n.Parts
	if changed {
		// Naming the first item of a step that has just begun is no item
		// that ended.
		if t.n.Parts > 0 {
			t.took()
		}
		t.n.Since = t.now()
	}
	t.n.Part, t.n.Parts, t.n.Doing = i, of, doing
	if changed {
		t.n.Usual = expected(t.env, t.n)
	}
	t.save()
}

// Log adds to the details.
func (t *Tracker) Log(text string) {
	if t == nil || strings.TrimSpace(text) == "" {
		return
	}
	if t.n.Log != "" && !strings.HasSuffix(t.n.Log, "\n") {
		t.n.Log += "\n"
	}
	t.n.Log += strings.TrimRight(text, "\n") + "\n"
	t.save()
}

// Tally adds to the count of problems that went away and that are still
// there, and returns the counts so far. A nil Tracker counts from nothing.
func (t *Tracker) Tally(gone, still int) (int, int) {
	if t == nil {
		return gone, still
	}
	t.n.Gone += gone
	t.n.Still += still
	if gone+still > 0 && t.n.Ended.IsZero() {
		t.save()
	}
	return t.n.Gone, t.n.Still
}

// End says how the fix ended.
func (t *Tracker) End(outcome, result string) {
	if t == nil || !t.n.Ended.IsZero() {
		return
	}
	// Only a step that ran to its end says how long such a step takes.
	if outcome == Fixed || outcome == Part || outcome == Unchecked || outcome == Undone {
		t.took()
	}
	t.n.Ended, t.n.Outcome, t.n.Result, t.n.Act = t.now(), outcome, result, ""
	t.save()
}

// Fail ends the note the page wrote, for a fix that broke off before it knew
// which finding it was about.
func Fail(env, result string) {
	n, ok := Load(env)
	if !ok || !n.Ended.IsZero() {
		return
	}
	now := time.Now().UTC()
	n.Ended, n.Updated, n.Outcome, n.Result, n.Act = now, now, Failed, result, ""
	if err := Save(env, n); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note the progress:", err)
	}
}

// Undoing reports whether the note is about taking a fix back.
func (t *Tracker) Undoing() bool { return t != nil && t.n.Undoing() }

// Ended reports whether End was called.
func (t *Tracker) Ended() bool { return t != nil && !t.n.Ended.IsZero() }
