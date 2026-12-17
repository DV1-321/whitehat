package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"

	"whitehat/internal/collect"
	"whitehat/internal/safefile"
)

// A round may ask a host for a closer look: one of the fixed questions in
// collect.Looks, by name. It writes the request into the environment folder
// and reaches nobody. The host's own collector answers at its next collection
// when it reads this folder (whitehat collect -env), and anywhere else when
// the owner runs "whitehat collect -look <name>" there. The answer arrives
// like every inventory does.
//
// When a round asks is a fixed rule (internal/assess says which host and why;
// internal/report adds the live watch's gaps). No model asks, and a request
// cannot word a question: the collector takes the name or ignores it.

// AskedLook is one request, and its answer once there is one.
type AskedLook struct {
	Host     string              `json:"host"`
	Look     string              `json:"look"`
	Why      string              `json:"why"`
	Asked    time.Time           `json:"asked"`
	Answered time.Time           `json:"answered,omitempty"` // when the inventory that carried the answer was collected
	Rows     []map[string]string `json:"rows,omitempty"`
}

const (
	// looksKept is how long a request and its answer are kept, and how long an
	// answer stands before the same look is asked for again.
	looksKept = 30 * 24 * time.Hour
	// looksRows bounds the rows kept of one answer.
	looksRows = 60
)

// AskedLooks reads the requests of an environment folder.
func AskedLooks(env string) []AskedLook {
	p := filepath.Join(env, Dir, collect.AskedFile)
	if st, err := os.Stat(p); err != nil || st.Size() > 1<<20 {
		return nil
	}
	b, err := os.ReadFile(p)
	var out []AskedLook
	if err != nil || json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

// Want is a look a round would like, before it is written down.
type Want struct{ Host, Look, Why string }

// SyncLooks brings the requests up to date and returns how many were newly
// asked and how many newly answered. answer returns what the newest inventory
// of a host says to a look, and when that inventory was collected.
func SyncLooks(env string, want []Want, answer func(host, look string) (time.Time, []map[string]string, bool), now time.Time) (asked, answered int, err error) {
	old := AskedLooks(env)
	var keep []AskedLook
	for _, a := range old {
		if now.Sub(a.Asked) > looksKept {
			continue
		}
		if a.Answered.IsZero() {
			if at, rows, ok := answer(a.Host, a.Look); ok && !at.Before(a.Asked) {
				if len(rows) > looksRows {
					rows = rows[:looksRows]
				}
				a.Answered, a.Rows = at, rows
				answered++
			} else if now.Sub(a.Asked) > collect.AskedFor {
				continue // it stood for a week unanswered; the rule asks again if it still holds
			}
		}
		keep = append(keep, a)
	}
	for _, w := range want {
		have := false
		for i, a := range keep {
			if a.Host == w.Host && a.Look == w.Look {
				have = true
				if a.Answered.IsZero() {
					keep[i].Why = w.Why
				}
			}
		}
		if !have {
			keep = append(keep, AskedLook{Host: w.Host, Look: w.Look, Why: w.Why, Asked: now})
			asked++
		}
	}
	if len(keep) == 0 && len(old) == 0 {
		return 0, 0, nil
	}
	sort.SliceStable(keep, func(i, j int) bool { return keep[i].Asked.Before(keep[j].Asked) })
	b, _ := json.MarshalIndent(keep, "", "  ")
	if err := safefile.MkdirAll(filepath.Join(env, Dir), 0o750); err != nil {
		return 0, 0, err
	}
	return asked, answered, safefile.Write(filepath.Join(env, Dir, collect.AskedFile), append(b, '\n'), 0o640)
}

// lookAbout says what a look reads, in the catalogue's own words.
func lookAbout(name string) string {
	for _, l := range collect.Looks {
		if l.Name == name {
			return l.About
		}
	}
	return ""
}
