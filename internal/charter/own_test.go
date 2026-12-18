package charter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/seal"
)

func TestOwnRulesAreRowsTheCharterKnows(t *testing.T) {
	for _, o := range OwnRules {
		if !knownRuleKeys[o.Key] || o.On == "" || o.Off == "" || o.On == o.Off || o.What == "" {
			t.Errorf("%+v", o)
		}
		// Every value is one the charter takes.
		_, path := alsoCharter(t, "safe")
		raw, _ := os.ReadFile(path)
		for _, v := range []string{o.On, o.Off, o.Least} {
			if v == "" {
				continue
			}
			text := strings.Replace(string(raw), "| auto_actions | safe |", "| auto_actions | safe |\n| "+o.Key+" | "+v+" |", 1)
			if o.Key == "auto_actions" {
				text = strings.Replace(string(raw), "| auto_actions | safe |", "| auto_actions | "+v+" |", 1)
			}
			if c, err := Parse(text); err != nil || ownValue(&c.Rules, o.Key) != v {
				t.Errorf("%s: %s: %v", o.Key, v, err)
			}
		}
	}
	for _, k := range Recommended {
		if o, ok := OwnRuleOf(k); !ok || k == "finding_fixes" {
			t.Errorf("recommended: %q %+v", k, o)
		}
	}
	// Nothing that reaches another computer or cuts the network is a switch.
	for _, k := range []string{"remote_fixes", "remote_answers", "cloud_models", "read_secret_contents", "scheduled_collection", "emergency_isolation", "model_fixes", "mcp", "cluster_collector", "remote_view"} {
		if _, ok := OwnRuleOf(k); ok {
			t.Errorf("%s is a switch", k)
		}
	}
}

func TestSetOwnRules(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	env, path := alsoCharter(t, "approve")
	load := func() *Charter {
		t.Helper()
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// Unknown rows and fixing findings without the first choice are refused,
	// and nothing is written.
	before, _ := os.ReadFile(path)
	for _, bad := range []map[string]string{{"remote_fixes": "alone"}, {"finding_fixes": "alone"}, {"containment": "off"}, {"auto_actions": "maybe"}, {"live_drill": ""}} {
		if _, err := SetOwnRules(path, bad, "a test", "", now); err == nil {
			t.Errorf("%v was taken", bad)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("a refused change wrote to the charter")
	}

	// An unticked switch whose row is not on is left as it is: approve stays
	// approve, and a missing containment row stays missing.
	c := load()
	if w := Ticks(c.Rules, map[string]bool{"auto_actions": false, "containment": false}, false); len(w) != 0 {
		t.Errorf("nothing to change: %v", w)
	}
	// With record, the setup program's "no" is kept where it changes nothing.
	if w := Ticks(c.Rules, map[string]bool{"auto_actions": false, "containment": false, "live_drill": false}, true); len(w) != 1 || w["live_drill"] != "off" {
		t.Errorf("recorded no: %v", w)
	}

	// The recommended set, from approve: auto_actions first.
	on := map[string]bool{}
	for _, k := range Recommended {
		on[k] = true
	}
	ch, err := SetOwnRules(path, Ticks(c.Rules, on, false), "a test", "", now)
	if err != nil || len(ch) != len(Recommended) || ch[0] != "auto_actions" {
		t.Fatalf("recommended: %v %v", ch, err)
	}
	c = load()
	if on, decided := RecommendedOn(c.Rules); !on || !decided || c.Rules.Containment != "auto" || c.Rules.UnusedPorts != "close" || c.Rules.FindingFixes != "off" {
		t.Errorf("after: %+v", c.Rules)
	}
	if log, _ := os.ReadFile(filepath.Join(env, ChangesLog)); !strings.Contains(string(log), "auto_actions: approve -> safe (the owner, from a test)") || strings.Count(string(log), "\n") != len(Recommended) {
		t.Errorf("log: %q", log)
	}

	// Fixing findings, and something ticked below; then the first choice off
	// takes away what needs it, in an order that keeps the charter valid.
	if _, err := SetOwnRules(path, map[string]string{"finding_fixes": "alone"}, "a test", "", now); err != nil {
		t.Fatal(err)
	}
	if err := SetAutoAlso(path, []string{"guest-off"}, "a test", "", now); err != nil {
		t.Fatal(err)
	}
	ch, err = SetOwnRules(path, map[string]string{"auto_actions": "approve"}, "a test", "", now)
	if err != nil || strings.Join(ch, ",") != "finding_fixes,auto_actions_also,auto_actions" {
		t.Fatalf("off: %v %v", ch, err)
	}
	c = load()
	if c.Rules.AutoActions != "approve" || c.Rules.FindingFixes != "off" || len(c.Rules.AutoAlso) != 0 || c.Rules.SelfRepair != "alone" {
		t.Errorf("after off: %+v", c.Rules)
	}
	if on, decided := RecommendedOn(c.Rules); on || !decided {
		t.Error("recommended still on")
	}
	// Switched off, containment goes back to a person's blocks, not to none.
	if _, err := SetOwnRules(path, Ticks(load().Rules, map[string]bool{"containment": false}, false), "a test", "", now); err != nil || load().Rules.Containment != "allowed" {
		t.Errorf("containment off: %v %q", err, load().Rules.Containment)
	}

	// Only reporting is a choice too.
	if _, err := SetOwnRules(path, map[string]string{"auto_actions": "none"}, "a test", "", now); err != nil || load().Rules.AutoActions != "none" {
		t.Errorf("none: %v", err)
	}

	// A fresh charter has never been asked; a recorded no counts as asked,
	// and writes the row though it means what its absence meant.
	env2, path2 := alsoCharter(t, "none")
	c2, _ := Load(path2)
	if _, decided := RecommendedOn(c2.Rules); decided {
		t.Error("the fixture charter counts as asked")
	}
	if ch, err := SetOwnRules(path2, Ticks(c2.Rules, map[string]bool{"live_drill": false, "self_repair": false}, true), "a test", "", now); err != nil || len(ch) != 2 {
		t.Fatalf("recorded no: %v %v", ch, err)
	}
	c2, _ = Load(path2)
	if _, decided := RecommendedOn(c2.Rules); !decided || c2.Rules.Raw["live_drill"] != "off" {
		t.Errorf("after the no: %+v", c2.Rules.Raw)
	}
	if log, _ := os.ReadFile(filepath.Join(env2, ChangesLog)); !strings.Contains(string(log), "live_drill:") {
		t.Errorf("log: %q", log)
	}
}

func TestSetOwnRulesSealed(t *testing.T) {
	seal.PinDir = t.TempDir()
	t.Cleanup(func() { seal.PinDir = "" })
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	env, path := alsoCharter(t, "none")
	const pass = "correct horse battery"
	if _, err := seal.Make(env, pass, false, now); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	want := map[string]string{"auto_actions": "safe", "live_drill": "weekly"}
	if _, err := SetOwnRules(path, want, "a test", "", now); err != ErrNeedsPassphrase {
		t.Errorf("without a passphrase: %v", err)
	}
	if _, err := SetOwnRules(path, want, "a test", "not the passphrase", now); err != seal.ErrPassphrase {
		t.Errorf("with a wrong passphrase: %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) || !seal.Check(env).Intact() {
		t.Fatal("a refused change touched the charter or the seal")
	}
	if ch, err := SetOwnRules(path, want, "a test", pass, now); err != nil || len(ch) != 2 {
		t.Fatalf("%v %v", ch, err)
	}
	c, err := Load(path)
	if err != nil || !c.Seal.Intact() || c.FromSeal || c.Rules.AutoActions != "safe" || c.Rules.LiveDrill != "weekly" {
		t.Fatalf("after the owner's change: %v, seal %+v, from seal %v, %+v", err, c.Seal, c.FromSeal, c.Rules)
	}
}
