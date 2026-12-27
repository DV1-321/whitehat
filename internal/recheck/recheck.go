// Package recheck keeps the note of whitehat reading this computer again.
//
// A finding stays as it is until its host is collected and assessed again, so
// a problem a person has just fixed would look open for up to a day. "whitehat
// recheck" closes that gap on the computer it runs on: it collects this
// computer (the same read-only collection a person starts by hand) and
// assesses. A fix made with whitehat on this computer is followed by one.
//
// The note here is what the overview page reads: that a check is running, and
// afterwards which findings are gone and which are still there. It decides
// nothing.
package recheck

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/safefile"
)

// Name is the file in the environment folder.
const Name = "recheck.json"

// Limit is how long a check may take before the page stops waiting for it.
const Limit = 20 * time.Minute

// Shown is how long the page shows the result of a check that ended.
const Shown = 30 * time.Minute

// AfterUndo is why a host is read again once a fix was taken back: a problem
// that shows again then is no alarm.
const AfterUndo = "after a fix was taken back"

// Status is one check: started, and later ended.
type Status struct {
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended,omitempty"`
	Host    string    `json:"host"`
	Why     string    `json:"why,omitempty"` // in words: "after a fix", "you asked"
	Error   string    `json:"error,omitempty"`
	// Gone, Still and New are the host's findings by title, compared with the
	// assessment before the check.
	Gone  []string `json:"gone,omitempty"`
	Still []string `json:"still,omitempty"`
	New   []string `json:"new,omitempty"`
	// Expected are findings still seen that the owner said they expect. They
	// are not counted as open, so they are not in Still or New.
	Expected []string `json:"expected,omitempty"`
	// Stayed says, by title, why a finding in Still is still there, where
	// whitehat can say it in a few words (report.Stays).
	Stayed map[string]string `json:"stayed,omitempty"`
}

// Save writes the note.
func Save(env string, s Status) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(env, Name), b, 0o640)
}

// Load reads the note; false when there is none.
func Load(env string) (Status, bool) {
	var s Status
	b, err := os.ReadFile(filepath.Join(env, Name))
	if err != nil || json.Unmarshal(b, &s) != nil || s.Started.IsZero() {
		return Status{}, false
	}
	return s, true
}

// Running reports whether a check started and has not ended, within Limit.
func (s Status) Running(now time.Time) bool {
	return !s.Started.IsZero() && s.Ended.IsZero() && now.Sub(s.Started) < Limit
}

// Recent reports whether a check ended within Shown.
func (s Status) Recent(now time.Time) bool {
	return !s.Ended.IsZero() && now.Sub(s.Ended) < Shown
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func list(items []string) string {
	const max = 6
	if len(items) > max {
		return strings.Join(items[:max], "; ") + fmt.Sprintf("; and %d more", len(items)-max)
	}
	return strings.Join(items, "; ")
}

// Text says what the check found, in words.
func (s Status) Text() string {
	const stamp = "2006-01-02 15:04 UTC"
	if s.Ended.IsZero() {
		return "whitehat is reading " + s.Host + " again (started " + s.Started.UTC().Format(stamp) + "). The findings below are from before; this page loads again by itself until the check is done."
	}
	if s.Error != "" {
		return "whitehat tried to read " + s.Host + " again at " + s.Ended.UTC().Format(stamp) + " and that did not finish: " + s.Error + " The findings below are from before."
	}
	var b strings.Builder
	b.WriteString("whitehat read " + s.Host + " again at " + s.Ended.UTC().Format(stamp) + ". ")
	if len(s.Gone) > 0 {
		b.WriteString(count(len(s.Gone), "finding is", "findings are") + " gone: " + list(s.Gone) + ". ")
	} else {
		b.WriteString("No finding went away. ")
	}
	if len(s.New) > 0 {
		b.WriteString(count(len(s.New), "finding is", "findings are") + " new: " + list(s.New) + ". ")
	}
	if len(s.Still) > 0 {
		b.WriteString(count(len(s.Still), "finding is", "findings are") + " still there.")
	} else if len(s.New) > 0 {
		// A new finding is open, so "nothing is left open" would be false.
		b.WriteString("Nothing from before is still there.")
	} else {
		b.WriteString("Nothing is left open on " + s.Host + ".")
	}
	if len(s.Expected) > 0 {
		b.WriteString(" " + count(len(s.Expected), "more is one", "more are ones") + " you said you expect, and not counted as open.")
	}
	return strings.TrimSpace(b.String())
}

// Tone is how the page colours the note: "bad" when the check did not finish
// or found something new, "good" when a finding went away and nothing is new,
// and "" while it runs or when nothing changed: a finding still there after a
// fix is no alarm, and the lines say why it stayed.
func (s Status) Tone() string {
	switch {
	case s.Ended.IsZero():
		return ""
	case s.Error != "" || len(s.New) > 0 && s.Why != AfterUndo:
		return "bad"
	case len(s.Gone) > 0:
		return "good"
	}
	return ""
}

// Lines are the findings still there after the check, each with why it
// stayed where whitehat can say it.
func (s Status) Lines() []string {
	if s.Ended.IsZero() || s.Error != "" {
		return nil
	}
	var out []string
	for _, t := range s.Still {
		if why := s.Stayed[t]; why != "" {
			t += ": " + why
		}
		out = append(out, "Still there: "+t)
	}
	return out
}
