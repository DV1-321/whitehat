package remediate

import (
	"encoding/json"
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
	Alone  bool   // nobody asked for it (see alone.go)
	Key    string // the finding it was for, when the log says; "" in older logs
	// Proven: the log only administrators can write says so too. Undoing it on
	// this computer, which takes those rights, goes by that log alone.
	Proven bool
	// Part: whitehat changed only part of it (see Standing).
	Part bool
	// Until is when it ends by itself; the zero time: it does not.
	Until time.Time
}

// NativeTitle names a fix whitehat makes with its own code (internal/fix,
// native.go), which this package cannot know: the fix package sets it. ok is
// false for a kind or target it does not know.
var NativeTitle func(kind, target string) (title string, ok bool)

// fixTitle names a logged fix: from the catalogue, or else one of whitehat's
// own code. ok is false for one whitehat cannot describe.
func fixTitle(kind, target string) (string, bool) {
	if title, _, err := Describe(kind, target); err == nil {
		return title, true
	}
	if NativeTitle != nil && kind != "control" && target != "" {
		return NativeTitle(kind, target)
	}
	return "", false
}

// Fixes lists the fixes made after since that still stand, newest first. A
// fix that was undone, or tried again later without success, is not one; one
// whose undo failed is. A logged name that is no longer in the catalogue is left out: the log is a
// file on disk, and only what whitehat can still describe is shown.
func Fixes(dir string, since time.Time) []Made { return fixes(dir, since, false) }

// Standing lists everything there is to take back: the fixes that still
// stand, and those of whitehat's own code that changed only part of what they
// were to change (two of three forwards on the router, say), which the log
// calls failed.
func Standing(dir string) []Made { return fixes(dir, time.Time{}, true) }

func fixes(dir string, since time.Time, parts bool) []Made {
	b, err := readLog(dir, false)
	if err != nil {
		return nil
	}
	last := map[string]logEntry{}
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) != nil || (e.Action != "fix" && e.Action != "undo") {
			continue
		}
		if !e.changed() {
			continue // nothing was changed, so nothing to follow
		}
		tail := "\x00" + e.ID + "\x00" + e.Target
		if e.Action == "undo" && e.Where == "" && !e.Local {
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
	proven := map[string]word{}
	if own, err := readLog(dir, true); err == nil {
		proven = lastWords(own, logEntry.changed)
	}
	var out []Made
	for _, e := range last {
		_, listed := KindByID(e.ID)
		part := parts && e.Outcome == "failed" && e.Was != "" && e.Target != "" && !listed
		if e.Action != "fix" || (e.Outcome != "fixed" && !part) || !e.At.After(since) {
			continue
		}
		m := Made{At: e.At, Host: e.Where, Kind: e.ID, Target: e.Target, Alone: e.Mode == ModeAlone, Key: e.Finding, Part: part}
		if e.Until != nil {
			m.Until = *e.Until
		}
		if e.Target == "" {
			m.Kind, m.Target = "control", e.ID
		}
		title, ok := fixTitle(m.Kind, m.Target)
		if !ok {
			continue
		}
		m.Title = title
		p, ok := proven[logKey(e.Where, e.ID, e.Target)]
		m.Proven = ok && p.Action == "fix" && p.Outcome == e.Outcome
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
