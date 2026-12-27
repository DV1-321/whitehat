package main

import (
	"testing"
	"time"

	"whitehat/internal/isolate"
	"whitehat/internal/locker"
)

// A network cut that a person starts, and the reconnect, are lines of the
// evidence record, as the live watch's own cut is; a run that changed nothing
// writes none.
func TestCutFacts(t *testing.T) {
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	on := isolate.State{Computer: "PC1"}
	cut := isolate.State{Active: true, At: at, Computer: "PC1"}
	again := isolate.State{Active: true, At: at.Add(time.Hour), Computer: "PC1"}
	for _, c := range []struct {
		name          string
		before, after isolate.State
		action        string
	}{
		{"cut", on, cut, "cut"},
		{"cut again while the record says cut", cut, again, "cut"},
		{"reconnect", cut, on, "reconnect"},
		{"nothing happened", on, on, ""},
		{"still cut", cut, cut, ""},
	} {
		facts := cutFacts(c.before, c.after)
		if facts["action"] != c.action || (c.action == "") != (facts == nil) {
			t.Errorf("%s: %v", c.name, facts)
		}
		if facts == nil {
			continue
		}
		if facts["host"] != "PC1" || facts["by"] != "a person" {
			t.Errorf("%s: %v", c.name, facts)
		}
		if _, err := locker.Append(t.TempDir(), "isolate", facts, nil, at); err != nil {
			t.Errorf("%s: the record refuses it: %v", c.name, err)
		}
	}
}
