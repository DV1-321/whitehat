package agent

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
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
	tr.Tried("h1", "k", now, "")
	if tr.Due("h1", "k", now.Add(5*time.Hour)) || !tr.Due("h1", "k", now.Add(6*time.Hour)) {
		t.Error("the second try is not six hours after the first")
	}
	tr.Tried("h1", "k", now.Add(6*time.Hour), "")
	if tr.Due("h1", "k", now.Add(29*time.Hour)) || !tr.Due("h1", "k", now.Add(30*time.Hour)) {
		t.Error("the third try is not a day after the second")
	}
	tr.Tried("h1", "k", now.Add(30*time.Hour), "[could not be checked] A service: could not be checked: access denied")
	if tr.Due("h1", "k", now.Add(300*time.Hour)) || !tr.Stuck("h1", "k") {
		t.Error("it went on after the last try")
	}
	tr.Tried("h2", "k", now, strings.Repeat("é", 400))
	if err := tr.Save(env); err != nil {
		t.Fatal(err)
	}
	back := LoadTries(env)
	if !back.Stuck("h1", "k") || back[TryID("h2", "k")].N != 1 {
		t.Fatalf("read back: %+v", back)
	}
	if got := back[TryID("h1", "k")].Said; got != "[could not be checked] A service: could not be checked: access denied" {
		t.Errorf("what the fix answered: %q", got)
	}
	if got := back[TryID("h2", "k")].Said; len(got) > saidMax+3 || !utf8.ValidString(got) || !strings.HasSuffix(got, "...") {
		t.Errorf("a long answer is not cut at a whole character: %d bytes", len(got))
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
	// What did not take is said apart from what comes within the hour.
	words := func(s State) string {
		for _, n := range Needs(s, true) {
			if n.Kind == "fix" {
				return n.Text
			}
		}
		return ""
	}
	if w := words(State{Now: now, FixesAlone: true, Fixable: 1, Later: 2}); !strings.Contains(w, "1 open finding") || !strings.Contains(w, "applies it by itself within the hour") || !strings.Contains(w, "2 more did not take") {
		t.Errorf("fixable and later: %q", w)
	}
	if w := words(State{Now: now, FixesAlone: true, Later: 1}); !strings.Contains(w, "did not take the last time") || strings.Contains(w, "within the hour") {
		t.Errorf("later only: %q", w)
	}
	if w := words(State{Now: now, FixesAlone: true}); w != "" {
		t.Errorf("nothing to come: %q", w)
	}
	// What whitehat leaves for the owner is still said with finding_fixes: alone.
	var wait string
	for _, n := range Needs(State{Now: now, FixesAlone: true, Waiting: 2}, true) {
		if n.Kind == "fix-wait" {
			wait = n.Text + " " + n.How
		}
	}
	if !strings.Contains(wait, "2 open findings") || !strings.Contains(wait, "They wait for you") || !strings.Contains(wait, "Fix all") {
		t.Errorf("what waits for the owner: %q", wait)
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

// The computer whitehat runs on files its own inventory, so the advice for it
// is the page's button, not a file to copy; another host's still is.
func TestCollectHow(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	s := State{Now: now, Env: "home", Hosts: []Host{{Name: "pc1", Local: true, Collector: "osquery"}, {Name: "pc2", Collector: "osquery"}}}
	how := map[string]string{}
	for _, n := range Needs(s, true) {
		if n.Kind == "collect" {
			how[n.Host] = n.How
		}
	}
	if h := how["pc1"]; !strings.Contains(h, "Check this computer again") || !strings.Contains(h, "whitehat recheck -env home") || strings.Contains(h, "copy the file") {
		t.Errorf("this computer: %q", h)
	}
	if h := how["pc2"]; !strings.Contains(h, "copy the file") {
		t.Errorf("another host: %q", h)
	}
}
