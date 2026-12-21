package remediate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/safefile"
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

// MayAlone reports whether whitehat may put c right alone: it is marked Safe,
// or it is marked Also and the charter's list names it. Manual controls and
// those that work on a target never qualify, whatever the list says.
func (c Control) MayAlone(also []string) bool {
	if c.Safe {
		return true
	}
	if !c.Also || c.Manual || c.NeedsTarget {
		return false
	}
	for _, id := range also {
		if id == c.ID {
			return true
		}
	}
	return false
}

// AloneControls returns the controls whitehat may put right alone under a
// charter whose auto_actions_also holds also.
func AloneControls(also []string) []Control {
	var out []Control
	for _, c := range Controls {
		if c.MayAlone(also) {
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
	return safefile.Write(filepath.Join(dir, runFile), append(b, '\n'), 0o640)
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
	Down    bool   // an update that restarted a program which has not started again (see Down)
	// Finding: the fix of a finding (finding_fixes: alone, unused_ports:
	// close), not a protection the run alone keeps. Target is what it
	// changed, and Key the finding, when the log says (older logs do not).
	Finding     bool
	Target, Key string
}

// Alone lists what whitehat changed alone since then, newest first.
func Alone(dir string, since time.Time) []Act {
	b, err := readLog(dir, false)
	if err != nil {
		return nil
	}
	byID := map[string]Control{}
	for _, c := range Controls {
		byID[c.ID] = c
	}
	var out []Act
	last := map[string]time.Time{} // host and control -> its last fix alone that took
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) != nil || e.Mode != ModeAlone || e.Action != "fix" {
			continue
		}
		c, known := byID[e.ID]
		finding := false
		if !known && e.Target != "" {
			// The fix of a finding, made alone (finding_fixes: alone, or
			// unused_ports: close for one of whitehat's own code).
			if title, ok := fixTitle(e.ID, e.Target); ok {
				c, known, finding = Control{ID: e.ID, Title: title}, true, true
				if k, ok := KindByID(e.ID); ok {
					c.Repeats = k.Update // an update is no protection switched back on
				}
			}
		}
		if !known || (e.Outcome != "fixed" && e.Outcome != "failed") {
			continue
		}
		a := Act{At: e.At, Control: c, Host: e.Where, Fixed: e.Outcome == "fixed", Detail: oneLine(e.Detail), Finding: finding, Target: e.Target, Key: e.Finding}
		a.Down = !a.Fixed && c.Repeats && strings.Contains(a.Detail, Down)
		// The log of this folder holds this computer's changes and, where the
		// charter says remote_fixes: alone, those made on other hosts from here.
		k := e.Where + "\x00" + e.ID + "\x00" + e.Target
		if t := last[k]; a.Fixed && !c.Repeats && !t.IsZero() && e.At.Sub(t) <= againWithin {
			a.Again = true
		}
		if a.Fixed {
			last[k] = e.At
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

// lastAlone is when whitehat last fixed that control alone on that host after
// since, or the zero time.
func lastAlone(dir, id, where string, since time.Time) time.Time {
	var at time.Time
	for _, a := range Alone(dir, since) {
		if a.Control.ID == id && a.Host == where && a.Fixed && a.At.After(at) {
			at = a.At
		}
	}
	return at
}

// AloneTable is the snapshot table in which a host's own record of acting
// alone travels with its inventory, so that the place where the inventories
// are read can show what whitehat did on every host. The collector only
// reads the two files; it changes nothing.
const AloneTable = "whitehat_alone"

// remoteActs bounds how many changes one inventory may report.
const remoteActs = 200

// Rows renders the record in dir for a snapshot: whether the charter there
// allows acting alone, the last run, and the changes since then.
func Rows(dir string, allowed bool, since time.Time) []map[string]string {
	state := "0"
	if allowed {
		state = "1"
	}
	rows := []map[string]string{{"kind": "state", "allowed": state}}
	if r, ok := LastRun(dir); ok {
		rows = append(rows, map[string]string{"kind": "run", "at": r.At.UTC().Format(time.RFC3339),
			"checked": strconv.Itoa(r.Checked), "fixed": strconv.Itoa(r.Fixed), "left": strconv.Itoa(r.Left), "failed": strconv.Itoa(r.Failed)})
	}
	acts := Alone(dir, since)
	if len(acts) > remoteActs {
		acts = acts[:remoteActs] // newest first
	}
	for _, a := range acts {
		outcome := "failed"
		if a.Fixed {
			outcome = "fixed"
		}
		rows = append(rows, map[string]string{"kind": "act", "at": a.At.UTC().Format(time.RFC3339), "control": a.Control.ID, "outcome": outcome, "detail": a.Detail})
	}
	return rows
}

// Remote is what another host's inventory says about whitehat acting alone
// there. All of it is that host's word.
type Remote struct {
	Allowed bool // its own copy of the charter says auto_actions: safe
	Run     Run
	HasRun  bool
	Acts    []Act // newest first
}

// FromRows reads the rows Rows wrote, on the side that only has the
// inventory. The rows are untrusted: a row that names no control whitehat
// can put right alone there (the safe list, or one its owner may add, such
// as an updater), has no readable time or a count that cannot be is dropped,
// and the host's name is the one the inventory was filed under, never a
// row's.
func FromRows(host string, rows []map[string]string, since time.Time) Remote {
	safe := map[string]Control{}
	for _, c := range Controls {
		if c.Safe || (c.Also && !c.Manual && !c.NeedsTarget) {
			safe[c.ID] = c
		}
	}
	out := Remote{}
	count := func(s string) (int, bool) {
		n, err := strconv.Atoi(s)
		return n, err == nil && n >= 0 && n <= len(Controls)
	}
	var acts []Act
	for _, row := range rows {
		at, err := time.Parse(time.RFC3339, row["at"])
		switch row["kind"] {
		case "state":
			out.Allowed = row["allowed"] == "1"
		case "run":
			c, ok1 := count(row["checked"])
			f, ok2 := count(row["fixed"])
			l, ok3 := count(row["left"])
			x, ok4 := count(row["failed"])
			if err != nil || !ok1 || !ok2 || !ok3 || !ok4 || out.HasRun {
				continue
			}
			out.Run, out.HasRun = Run{At: at.UTC(), Host: host, Checked: c, Fixed: f, Left: l, Failed: x}, true
		case "act":
			c, known := safe[row["control"]]
			if err != nil || !known || (row["outcome"] != "fixed" && row["outcome"] != "failed") || len(acts) >= remoteActs {
				continue
			}
			a := Act{At: at.UTC(), Control: c, Host: host, Fixed: row["outcome"] == "fixed", Detail: oneLine(row["detail"])}
			a.Down = !a.Fixed && c.Repeats && strings.Contains(a.Detail, Down)
			acts = append(acts, a)
		}
	}
	sort.SliceStable(acts, func(i, j int) bool { return acts[i].At.Before(acts[j].At) })
	last := map[string]time.Time{}
	for i := range acts {
		a := &acts[i]
		if t := last[a.Control.ID]; a.Fixed && !a.Control.Repeats && !t.IsZero() && a.At.Sub(t) <= againWithin {
			a.Again = true
		}
		if a.Fixed {
			last[a.Control.ID] = a.At
		}
	}
	for i := len(acts) - 1; i >= 0; i-- {
		if acts[i].At.After(since) {
			out.Acts = append(out.Acts, acts[i])
		}
	}
	return out
}
