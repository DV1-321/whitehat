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
		{Host: "desk", Kind: "update-failed", Titles: []string{"The programs Chocolatey installed are up to date"}},
		{Host: "den", Kind: "update-down", Titles: []string{"Tailscale, Docker Desktop and Google Chrome run their makers' newest builds"}},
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
	if n := got["alone-host den"]; n.Rank <= urgentRank || !strings.Contains(n.How, "tasks -register") {
		t.Errorf("silent: %+v", n)
	}
	// An update that did not finish is said, and is no message to the phone:
	// nothing was switched off, and it is tried again.
	if n := got["alone-update desk"]; n.Rank <= urgentRank || !strings.Contains(n.Text, "Chocolatey") || strings.Contains(n.Text, "protection") {
		t.Errorf("update: %+v", n)
	}
	// But an update that restarted a program which did not start again
	// stopped what runs on it: that is said at once.
	if n := got["alone-down den"]; n.Rank > urgentRank || !strings.Contains(n.Text, "has not started again") || !strings.Contains(n.How, "Start-Service Tailscale") {
		t.Errorf("down: %+v", n)
	}
	if len(got) != 5 {
		t.Errorf("an unknown kind made a need: %v", got)
	}
	// A protection that keeps being switched off is new and urgent once.
	if Urgent(nil, Needs(s, true)) != 3 || Urgent(Needs(s, true), Needs(s, true)) != 0 {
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
