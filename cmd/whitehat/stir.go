package main

import (
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/watch"
)

// A round used to come once an hour, whatever happened in between: a warning
// of the live watch, a decoy that was tripped, a new inventory or a changed
// charter waited for the next one. The standing check for news ("whitehat
// agent -news -every") now looks at the environment folder every few seconds
// and starts a round when one of those has happened since the last round.
//
// What happened only says when a round runs. What the round then does is
// decided as in every round, by the charter and the fixed rules; nothing of an
// alert, an inventory or the charter's text is handed to it.

const (
	// stirEvery is how often the folder is looked at.
	stirEvery = 15 * time.Second
	// stirSettle is how long a file must have been left alone before it
	// counts: one that is still being written is not read half.
	stirSettle = 20 * time.Second
	// stirApart is the least time between a round and one started for
	// something that happened: whatever writes into the folder, rounds do not
	// follow each other faster than this.
	stirApart = 2 * time.Minute
)

// stirred is when each thing a round should look at last happened, by when
// its file was last written; zero when there is none.
type stirred struct {
	Alert, Inventory, Charter time.Time
}

// stirIn reads those times from the environment folder.
func stirIn(dir string, now time.Time) stirred {
	at := func(p string) time.Time {
		st, err := os.Stat(p)
		if err != nil || now.Sub(st.ModTime()) < stirSettle {
			return time.Time{}
		}
		return st.ModTime()
	}
	s := stirred{Alert: at(filepath.Join(dir, watch.AlertsName)), Charter: at(filepath.Join(dir, "CHARTER.md"))}
	files, _ := filepath.Glob(filepath.Join(dir, "inventory", "*.json"))
	for _, f := range files {
		if t := at(f); t.After(s.Inventory) {
			s.Inventory = t
		}
	}
	return s
}

// due says whether a round should run now for what happened, and why. round
// is when the last round was written down, and acted the newest thing a round
// was already started for, so that a round that failed is not started again
// for the same.
func (s stirred) due(round, acted, now time.Time) (bool, string) {
	since := round
	if acted.After(since) {
		since = acted
	}
	if now.Sub(round) < stirApart {
		return false, ""
	}
	switch {
	case s.Alert.After(since):
		return true, "the live watch wrote a warning"
	case s.Charter.After(since):
		return true, "CHARTER.md was written"
	case s.Inventory.After(since):
		return true, "an inventory arrived"
	}
	return false, ""
}

// newest is the newest of the three.
func (s stirred) newest() time.Time {
	t := s.Alert
	for _, o := range []time.Time{s.Inventory, s.Charter} {
		if o.After(t) {
			t = o
		}
	}
	return t
}

// roundWritten is when the last round was written down; zero when none was.
func roundWritten(dir string) time.Time {
	st, err := os.Stat(filepath.Join(dir, agent.Dir, "last-round.json"))
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}
