package agent

import (
	"testing"
	"time"
)

// A fix whitehat applies alone is tried at once, six hours after the first
// try, a day after the second, and then no more; a finding that went away is
// forgotten.
func TestTries(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	tr := LoadTries(env)
	if !tr.Due("h1", "k", now) || tr.Stuck("h1", "k") {
		t.Fatal("a first try is not due")
	}
	tr.Tried("h1", "k", now)
	if tr.Due("h1", "k", now.Add(5*time.Hour)) || !tr.Due("h1", "k", now.Add(6*time.Hour)) {
		t.Error("the second try is not six hours after the first")
	}
	tr.Tried("h1", "k", now.Add(6*time.Hour))
	if tr.Due("h1", "k", now.Add(29*time.Hour)) || !tr.Due("h1", "k", now.Add(30*time.Hour)) {
		t.Error("the third try is not a day after the second")
	}
	tr.Tried("h1", "k", now.Add(30*time.Hour))
	if tr.Due("h1", "k", now.Add(300*time.Hour)) || !tr.Stuck("h1", "k") {
		t.Error("it went on after the last try")
	}
	tr.Tried("h2", "k", now)
	if err := tr.Save(env); err != nil {
		t.Fatal(err)
	}
	back := LoadTries(env)
	if !back.Stuck("h1", "k") || back[TryID("h2", "k")].N != 1 {
		t.Fatalf("read back: %+v", back)
	}
	if !back.Keep(map[string]bool{TryID("h2", "k"): true}) || back.Stuck("h1", "k") || !back.Due("h1", "k", now) {
		t.Error("a finding that is gone was not forgotten")
	}
	if back.Keep(map[string]bool{TryID("h2", "k"): true}) {
		t.Error("nothing was dropped, and it said so")
	}
	s := State{Now: now, FixesAlone: true, Tried: MaxTries, Fixable: 2, Stuck: []Follow{{Host: "h1", Title: "an old service", Key: "k"}}}
	var kinds []string
	for _, n := range Needs(s, true) {
		kinds = append(kinds, n.Kind)
		if n.Kind == "fix-stuck" && n.Rank > urgentRank {
			t.Error("a fix it gave up on is not urgent")
		}
	}
	if len(kinds) != 2 || kinds[0] != "fix-stuck" || kinds[1] != "fix" {
		t.Errorf("needs: %v", kinds)
	}
}

// A try dated in the future (a clock that was ahead, or a note written by
// hand) never keeps whitehat from trying again; a few minutes ahead still
// counts as now.
func TestTriesFutureDate(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	tr := Tries{TryID("h", "k"): {Host: "h", Key: "k", N: 1, Last: now.Add(30 * 24 * time.Hour)}}
	if !tr.Due("h", "k", now) {
		t.Error("a try dated a month ahead stops the next try")
	}
	tr = Tries{TryID("h", "k"): {Host: "h", Key: "k", N: 1, Last: now.Add(5 * time.Minute)}}
	if tr.Due("h", "k", now) {
		t.Error("a try five minutes ahead is due again at once")
	}
	tr = Tries{TryID("h", "k"): {Host: "h", Key: "k", N: MaxTries, Last: now.Add(30 * 24 * time.Hour)}}
	if tr.Due("h", "k", now) {
		t.Error("a finding it gave up on is tried again")
	}
}
