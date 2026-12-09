package agent

import (
	"strings"
	"testing"
	"time"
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
	if got[0].Host != "" || got[0].Rank != urgentRank || !strings.Contains(got[0].Text, "on this computer") || !strings.Contains(got[0].How, "Schedule-Reports.ps1") {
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
