package agent

import (
	"strings"
	"testing"
	"time"
)

func TestNeedsFromTheRecordOfActingAlone(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	s := State{Now: now, Env: "e", Alone: []AloneNote{
		{Host: "desk", Kind: "again", Titles: []string{"Microsoft Defender real-time protection is on"}},
		{Host: "den", Kind: "failed", Titles: []string{"Windows Firewall is on for every network type"}, AsOf: now.Add(-time.Hour)},
		{Host: "den", Kind: "silent", AsOf: now.Add(-time.Hour)},
		{Host: "den", Kind: "something else"},
	}}
	got := map[string]Need{}
	for _, n := range Needs(s, true) {
		got[n.Kind+" "+n.Host] = n
	}
	if n := got["alone-again desk"]; n.Rank > urgentRank || !strings.Contains(n.Text, "Defender real-time") || strings.Contains(n.Text, "as of its inventory") {
		t.Errorf("again: %+v", n)
	}
	if n := got["alone-failed den"]; n.Rank > urgentRank || !strings.Contains(n.Text, "as of its inventory of 2026-03-01 11:00 UTC") {
		t.Errorf("failed: %+v", n)
	}
	if n := got["alone-host den"]; n.Rank <= urgentRank || !strings.Contains(n.How, "-AutoRemediate") {
		t.Errorf("silent: %+v", n)
	}
	if len(got) != 3 {
		t.Errorf("an unknown kind made a need: %v", got)
	}
	// A protection that keeps being switched off is new and urgent once.
	if Urgent(nil, Needs(s, true)) != 2 || Urgent(Needs(s, true), Needs(s, true)) != 0 {
		t.Error("urgent count is off")
	}
}

func TestNeedsAboutMessages(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	kinds := func(s State) string {
		var k []string
		for _, n := range Needs(s, true) {
			k = append(k, n.Kind)
		}
		return strings.Join(k, ",")
	}
	if k := kinds(State{Now: now}); k != "" {
		t.Errorf("off: %s", k)
	}
	if k := kinds(State{Now: now, NotifySet: true, NotifyFailed: now}); k != "" {
		t.Errorf("an address without the rule: %s", k)
	}
	if k := kinds(State{Now: now, NotifyOn: true}); k != "notify" {
		t.Errorf("the rule without an address: %s", k)
	}
	if k := kinds(State{Now: now, NotifyOn: true, NotifySet: true}); k != "" {
		t.Errorf("working: %s", k)
	}
	if k := kinds(State{Now: now, NotifyOn: true, NotifySet: true, NotifyFailed: now}); k != "notify" {
		t.Errorf("a failed message: %s", k)
	}
}
