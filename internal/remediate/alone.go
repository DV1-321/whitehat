package remediate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Acting alone.
//
// With auto_actions: safe in the charter, "whitehat remediate -apply -auto"
// (started by a scheduled task, never by a model or a page) puts right the
// controls marked Safe, on the computer it runs on, without asking. That is
// the whole of what whitehat does to a computer by itself:
//   - the list is the Safe controls of the catalogue and nothing else. No
//     finding, feed, inventory or model adds to it, picks from it or starts a
//     run;
//   - each of them switches a protection back on. None disables a service,
//     removes or downloads anything;
//   - a protection the owner said they expect to be off is left off (see
//     Options.Leave);
//   - every change is written to the log with the mode "unattended", and the
//     overview lists them (see Alone). A protection that had to be switched on
//     twice within a day is said so: something keeps switching it off, and
//     that is for a person to look at;
//   - each run leaves a note of when it looked (see SaveRun), so the owner can
//     see that it still runs.

// ModeAlone is the log's word for a change nobody asked for.
const ModeAlone = "unattended"

// againWithin is how far back a second fix of the same control is called a
// repeat.
const againWithin = 24 * time.Hour

// runFile is the note the last run alone left in the environment folder.
const runFile = "acting-alone.json"

// SafeControls returns the controls whitehat may put right alone.
func SafeControls() []Control {
	var out []Control
	for _, c := range Controls {
		if c.Safe {
			out = append(out, c)
		}
	}
	return out
}

// Run is what one run alone found.
type Run struct {
	At      time.Time `json:"at"`
	Host    string    `json:"host"`
	Checked int       `json:"checked"`
	Fixed   int       `json:"fixed"`
	Left    int       `json:"left"`
	Failed  int       `json:"failed"`
}

// SaveRun notes the outcome of a run alone, replacing the note before it.
func SaveRun(dir, host string, at time.Time, results []Result) error {
	r := Run{At: at.UTC(), Host: host, Checked: len(results)}
	for _, res := range results {
		switch res.State {
		case "fixed":
			r.Fixed++
		case "left":
			r.Left++
		case "failed", "error":
			r.Failed++
		}
	}
	b, _ := json.Marshal(r)
	return os.WriteFile(filepath.Join(dir, runFile), append(b, '\n'), 0o640)
}

// LastRun returns the note of the last run alone, if there is one.
func LastRun(dir string) (Run, bool) {
	var r Run
	b, err := os.ReadFile(filepath.Join(dir, runFile))
	if err != nil || json.Unmarshal(b, &r) != nil || r.At.IsZero() {
		return Run{}, false
	}
	return r, true
}

// Act is one change whitehat made alone, as the log has it.
type Act struct {
	At      time.Time
	Control Control // from the catalogue, by the logged ID
	Host    string
	Fixed   bool   // false: the fix was tried and did not take
	Detail  string // what the computer answered; a host's words
	Again   bool   // the same control had been fixed alone within a day before
}

// Alone lists what whitehat changed alone since then, newest first.
func Alone(dir string, since time.Time) []Act {
	b, err := os.ReadFile(filepath.Join(dir, LogName))
	if err != nil {
		return nil
	}
	byID := map[string]Control{}
	for _, c := range Controls {
		byID[c.ID] = c
	}
	var out []Act
	last := map[string]time.Time{} // control -> its last fix alone that took
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) != nil || e.Mode != ModeAlone || e.Action != "fix" {
			continue
		}
		c, known := byID[e.ID]
		if !known || (e.Outcome != "fixed" && e.Outcome != "failed") {
			continue
		}
		a := Act{At: e.At, Control: c, Host: e.Where, Fixed: e.Outcome == "fixed", Detail: oneLine(e.Detail)}
		if t := last[e.ID]; a.Fixed && !t.IsZero() && e.At.Sub(t) <= againWithin {
			a.Again = true
		}
		if a.Fixed {
			last[e.ID] = e.At
		}
		if e.At.After(since) {
			out = append(out, a)
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// lastAlone is when whitehat last fixed that control alone after since, or
// the zero time.
func lastAlone(dir, id string, since time.Time) time.Time {
	var at time.Time
	for _, a := range Alone(dir, since) {
		if a.Control.ID == id && a.Fixed && a.At.After(at) {
			at = a.At
		}
	}
	return at
}
