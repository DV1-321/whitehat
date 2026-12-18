package agent

import (
	"strings"
	"testing"
	"time"

	"whitehat/internal/wording"
)

// Tasks of whitehat that start another copy or end with an error are urgent:
// the round that says so may be the only part still running.
func TestNeedsAboutWhitehatItself(t *testing.T) {
	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	s := State{Now: now, Env: "e", Self: []SelfNote{
		{Lines: []string{"\"whitehat live watch\" ended with an error: code 1"}},
		{Host: "den", Lines: []string{"\"whitehat agent round\" starts another copy of whitehat than the installed one: C:\\old\\whitehat.exe"}, AsOf: now.Add(-2 * time.Hour)},
		{Host: "quiet"},
	}}
	var got []Need
	for _, n := range Needs(s, true) {
		if n.Kind == "whitehat" {
			got = append(got, n)
		}
	}
	if len(got) != 2 {
		t.Fatalf("want one need for this computer and one for den, have %v", got)
	}
	if got[0].Host != "" || got[0].Rank != urgentRank || !strings.Contains(got[0].Text, "on this computer") || !strings.Contains(got[0].How, "whitehat tasks -register") {
		t.Errorf("this computer: %+v", got[0])
	}
	if got[1].Host != "den" || !strings.Contains(got[1].Text, "as of its inventory of 2026-12-09 13:00 UTC") || !strings.Contains(got[1].Text, "that computer cannot tell you") {
		t.Errorf("den: %+v", got[1])
	}
	if Urgent(nil, got) != 2 {
		t.Error("they are urgent the first time they are seen")
	}
	if Urgent(got, got) != 0 {
		t.Error("and not announced again while they stay")
	}
}

// A task that runs but should be registered again is not urgent: nothing
// that should run by itself is missing.
func TestNeedsWhitehatTasksToRegisterAgain(t *testing.T) {
	now := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	line := "\"whitehat live watch\" still runs, but starts whitehat with administrator rights through PowerShell; register the task again"
	s := State{Now: now, Env: "e", Self: []SelfNote{
		{Lines: []string{line}, Weak: true},
		{Host: "den", Lines: []string{line}, AsOf: now.Add(-time.Hour), Weak: true},
	}}
	var got []Need
	for _, n := range Needs(s, true) {
		if n.Kind == "whitehat" {
			got = append(got, n)
		}
	}
	if len(got) != 2 || Urgent(nil, got) != 0 {
		t.Fatalf("%+v", got)
	}
	if strings.Contains(got[0].Text, "does not happen") || !strings.Contains(got[0].Text, "registered again") || strings.Contains(got[0].How, "Schedule-Collect.ps1") != (wording.OS == "windows") {
		t.Errorf("this computer: %+v", got[0])
	}
	if got[1].Host != "den" || !strings.HasPrefix(got[1].How, "On den: ") {
		t.Errorf("den: %+v", got[1])
	}
	if strings.Contains(got[0].Text, "gain administrator rights") {
		t.Errorf("a risk that was not said: %+v", got[0])
	}
	// Only a task that starts through PowerShell with administrator rights
	// could be used to gain them; one held back on battery could not.
	battery := "\"whitehat agent round\" still runs, but not while this computer runs on battery, so it is skipped for as long as the computer is unplugged; register the task again"
	s.Self = []SelfNote{{Lines: []string{line}, Weak: true, Escalates: true}, {Host: "den", Lines: []string{battery}, AsOf: now.Add(-time.Hour), Weak: true}}
	got = nil
	for _, n := range Needs(s, true) {
		if n.Kind == "whitehat" {
			got = append(got, n)
		}
	}
	if len(got) != 2 || !strings.Contains(got[0].Text, "gain administrator rights") || strings.Contains(got[1].Text, "gain administrator rights") || !strings.Contains(got[1].Text, "battery") {
		t.Fatalf("%+v", got)
	}
}
