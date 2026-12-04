package remediate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Made is one fix the log shows whitehat made and did not undo: the last word
// of the log about that control or target on that host.
type Made struct {
	At     time.Time
	Host   string // as logged; "" is the computer the log is on
	Kind   string // "control" or a targeted kind
	Target string // the control's ID, or the service, task or entry
	Title  string
	Alone  bool // nobody asked for it (see alone.go)
}

// Fixes lists the fixes made after since that still stand, newest first. A
// fix that was undone, or tried again later without success, is not one. A
// logged name that is no longer in the catalogue is left out: the log is a
// file on disk, and only what whitehat can still describe is shown.
func Fixes(dir string, since time.Time) []Made {
	b, err := os.ReadFile(filepath.Join(dir, LogName))
	if err != nil {
		return nil
	}
	last := map[string]logEntry{}
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) != nil || (e.Action != "fix" && e.Action != "undo") {
			continue
		}
		if e.Action == "fix" && e.Outcome == "already" {
			continue // nothing was changed, so nothing to follow
		}
		tail := "\x00" + e.ID + "\x00" + e.Target
		if e.Action == "undo" && e.Where == "" {
			// An undo that names no host (older logs) speaks for this
			// control wherever the log has it.
			for k := range last {
				if strings.HasSuffix(k, tail) {
					last[k] = e
				}
			}
		}
		last[e.Where+tail] = e
	}
	var out []Made
	for _, e := range last {
		if e.Action != "fix" || e.Outcome != "fixed" || !e.At.After(since) {
			continue
		}
		m := Made{At: e.At, Host: e.Where, Kind: e.ID, Target: e.Target, Alone: e.Mode == ModeAlone}
		if e.Target == "" {
			m.Kind, m.Target = "control", e.ID
		}
		title, _, err := Describe(m.Kind, m.Target)
		if err != nil {
			continue
		}
		m.Title = title
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].At.Equal(out[j].At) {
			return out[i].At.After(out[j].At)
		}
		return out[i].Host+out[i].Kind+out[i].Target < out[j].Host+out[j].Kind+out[j].Target
	})
	return out
}
