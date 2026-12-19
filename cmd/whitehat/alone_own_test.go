package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/health"
	"whitehat/internal/seal"
	"whitehat/internal/setup"
)

// "whitehat alone -recommended", as the setup programs run it: without -env
// it writes the charter of the folder whitehat's tasks look after, says in
// plain words what came of it, and keeps a no.
func TestAloneRecommended(t *testing.T) {
	pc := newPC(t, "0.4.0")
	path := filepath.Join(pc.env, "CHARTER.md")
	os.WriteFile(path, []byte(soloCharter("none", "off")), 0o640)
	pc.tasks = []health.Task{{Name: health.AloneTask, State: "Ready", Program: pc.exe, Arguments: "remediate -auto -apply -env '" + pc.env + "'"}}
	rules := func(p string) charter.Rules {
		t.Helper()
		c, err := charter.Load(p)
		if err != nil {
			t.Fatal(err)
		}
		return c.Rules
	}
	// Run from a folder with a charter of its own, which is not the one meant.
	other := t.TempDir()
	otherPath := filepath.Join(other, "CHARTER.md")
	os.WriteFile(otherPath, []byte(soloCharter("none", "off")), 0o640)
	was, _ := os.Getwd()
	if err := os.Chdir(other); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(was) })
	alone := func(args ...string) (string, error) {
		return said(t, func() error { return cmdAlone(args) })
	}

	out, err := alone("-recommended", "yes")
	if on, _ := charter.RecommendedOn(rules(path)); err != nil || !on || !strings.Contains(out, "takes care of the safe things by itself") {
		t.Fatalf("yes: %v, %+v\n%s", err, rules(path).Raw, out)
	}
	if r := rules(otherPath); r.AutoActions != "none" || r.Raw["self_repair"] != "" {
		t.Errorf("the folder it was run from was written: %+v", r.Raw)
	}
	if rules(path).FindingFixes == "alone" {
		t.Error("fixing findings alone is not one of the safe things")
	}
	if out, err = alone("-recommended", "yes"); err != nil || !strings.Contains(out, "Nothing to change") {
		t.Errorf("yes again: %v\n%s", err, out)
	}

	// No: none of them, and Fix this still works.
	out, err = alone("-recommended", "no")
	if r := rules(path); err != nil || setup.AloneIn(pc.env) != setup.AloneOff || r.AutoActions != "approve" || !strings.Contains(out, "does not take care") || strings.Contains(out, "Fix this does nothing") {
		t.Errorf("no: %v, %v, %+v\n%s", err, setup.AloneIn(pc.env), r.Raw, out)
	}
	// On a charter that says nothing yet, a no is kept, and says Fix this does nothing.
	os.WriteFile(path, []byte(soloCharter("none", "off")), 0o640)
	if out, err = alone("-recommended", "no"); err != nil || setup.AloneIn(pc.env) != setup.AloneOff || !strings.Contains(out, "Fix this does nothing") {
		t.Errorf("no at first: %v, %v\n%s", err, setup.AloneIn(pc.env), out)
	}

	// Rows by name, and what is refused.
	if _, err = alone("-env", pc.env, "-rules", "live_drill=weekly"); err != nil || rules(path).LiveDrill != "weekly" {
		t.Errorf("-rules: %v, %+v", err, rules(path).Raw)
	}
	for _, bad := range [][]string{
		{"-recommended", "perhaps"},
		{"-rules", "remote_fixes=alone"},
		{"-rules", "live_drill=daily"},
		{"-rules", "live_drill"},
		{"-recommended", "yes", "-allow", "program-updates"},
	} {
		if _, err := alone(bad...); err == nil {
			t.Errorf("%v was taken", bad)
		}
	}
	if r := rules(path); r.RemoteFixes == "alone" || r.LiveDrill != "weekly" || r.AutoActions != "none" {
		t.Errorf("a refused command changed the charter: %+v", r.Raw)
	}

	// A sealed charter asks for its passphrase.
	pins, ask := seal.PinDir, askPass
	seal.PinDir = t.TempDir()
	t.Cleanup(func() { seal.PinDir, askPass = pins, ask })
	const pass = "a long enough passphrase"
	if _, err := seal.Make(pc.env, pass, false, noon); err != nil {
		t.Fatal(err)
	}
	askPass = func(string) (string, error) { return "another one", nil }
	if _, err := alone("-recommended", "yes"); err == nil || rules(path).AutoActions != "none" {
		t.Errorf("a wrong passphrase: %v, %+v", err, rules(path).Raw)
	}
	askPass = func(string) (string, error) { return pass, nil }
	if out, err := alone("-recommended", "yes"); err != nil || setup.AloneIn(pc.env) != setup.AloneOn || !strings.Contains(out, "sealed again") {
		t.Errorf("the passphrase: %v, %v\n%s", err, setup.AloneIn(pc.env), out)
	}
	if c, _ := charter.Load(path); !c.Seal.Intact() {
		t.Errorf("the seal: %+v", c.Seal)
	}
}
