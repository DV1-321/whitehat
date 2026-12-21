package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/health"
	"whitehat/internal/remediate"
	"whitehat/internal/seal"
	"whitehat/internal/setup"
)

// said runs f and returns what it printed.
func said(t *testing.T, f func() error) (string, error) {
	t.Helper()
	was := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	got := make(chan string)
	go func() { b, _ := io.ReadAll(r); got <- string(b) }()
	err = f()
	os.Stdout = was
	w.Close()
	return <-got, err
}

// soloCharter is the charter of a customer with one computer, which acts says
// may not act alone.
func soloCharter(acts, update string) string {
	return "---\nenvironment: home\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| pc1 | windows | high |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | " + acts + " |\n| self_update | " + update + " |\n"
}

// The hourly run keeps whitehat itself up to date under every charter, and
// ends well when that is all it may do: one computer, nothing else allowed.
func TestHourlyRunLooksAfterItselfAlone(t *testing.T) {
	ctx := context.Background()
	for _, acts := range []string{"none", "approve"} {
		why := "your charter says auto_actions: " + acts
		if !remediate.Supported { // a Mac
			why = "the protections it can put right by itself are those of"
		}
		pc := newPC(t, "0.4.0")
		run := func(update string) string {
			t.Helper()
			os.WriteFile(filepath.Join(pc.env, "CHARTER.md"), []byte(soloCharter(acts, update)), 0o640)
			out, err := said(t, func() error { return cmdRemediate(ctx, []string{"-auto", "-apply", "-env", pc.env}) })
			if err != nil {
				t.Fatalf("%s, %s: %v", acts, update, err)
			}
			return out
		}
		pc.publish("0.5.0")
		for _, update := range []string{"off", "follow"} {
			if out := run(update); pc.installed() != "0.4.0" || !strings.Contains(out, "looked after itself only: "+why) {
				t.Errorf("%s, %s: installed %s, said %q", acts, update, pc.installed(), out)
			}
		}
		if run("alone"); pc.installed() != "0.5.0" || loadUpdate().State != upDone {
			t.Errorf("%s: not updated: %v", acts, pc.ran)
		}
		// Without administrator rights it can look after nothing.
		elevated = func() bool { return false }
		if err := cmdRemediate(ctx, []string{"-auto", "-apply", "-env", pc.env}); err == nil || !strings.Contains(err.Error(), "acting alone is off") {
			t.Errorf("%s, not elevated: %v", acts, err)
		}
	}
}

// "whitehat update -auto" writes the one row, and says what comes of it.
func TestUpdateAuto(t *testing.T) {
	ctx := context.Background()
	pc := newPC(t, "0.4.0")
	path := filepath.Join(pc.env, "CHARTER.md")
	os.WriteFile(path, []byte(soloCharter("none", "off")), 0o640)
	auto := func(answer string) (string, error) {
		return said(t, func() error { return cmdUpdate(ctx, []string{"-auto", answer, "-env", pc.env}) })
	}
	rule := func() string {
		c, err := charter.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return c.Rules.SelfUpdate
	}
	if _, err := auto("perhaps"); err == nil || rule() != "off" {
		t.Errorf("an answer that is none: %v, %s", err, rule())
	}
	out, err := auto("yes")
	if err != nil || rule() != "alone" || !strings.Contains(out, "keeps itself up to date") || !strings.Contains(out, "whitehat tasks -register") {
		t.Errorf("yes: %v, %s, %q", err, rule(), out)
	}
	pc.tasks = []health.Task{{Name: health.AloneTask, State: "Ready", Program: `C:\Program Files\whitehat\whitehat.exe`}}
	if out, _ = auto("yes"); strings.Contains(out, "-register") {
		t.Errorf("it asks for a task that is there: %q", out)
	}
	// One computer that waits for another would wait for good.
	if out, err = auto("follow"); err != nil || rule() != "follow" || !strings.Contains(out, "names no other computer") {
		t.Errorf("follow: %v, %s, %q", err, rule(), out)
	}
	if why := notYet(pc.env, "0.5.0", "follow", updateNote{}, noon); why != nobodyFirst {
		t.Errorf("a release that nobody runs first: %q", why)
	}
	if out, _ = said(t, func() error { return cmdCharter([]string{"-env", pc.env}) }); !strings.Contains(out, "names no other computer") {
		t.Errorf("the charter command does not say so: %q", out)
	}
	if _, err := said(t, func() error { return cmdUpdate(ctx, []string{"-auto", "no", "-apply", "-env", pc.env}) }); err == nil || rule() != "follow" {
		t.Errorf("-auto with -apply: %v, %s", err, rule())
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
	if _, err := auto("yes"); err == nil || rule() != "follow" {
		t.Errorf("a wrong passphrase: %v, %s", err, rule())
	}
	askPass = func(string) (string, error) { return pass, nil }
	if out, err := auto("yes"); err != nil || rule() != "alone" || !strings.Contains(out, "sealed again") {
		t.Errorf("the passphrase: %v, %s, %q", err, rule(), out)
	}
	if c, _ := charter.Load(path); !c.Seal.Intact() {
		t.Errorf("the seal: %+v", c.Seal)
	}
}

// A no to "keep whitehat up to date" is written down although it changes
// nothing, so the setup program does not ask again as if nobody had answered.
func TestUpdateAutoNoIsKept(t *testing.T) {
	pc := newPC(t, "0.4.0")
	path := filepath.Join(pc.env, "CHARTER.md")
	without := strings.Replace(soloCharter("none", "off"), "| self_update | off |\n", "", 1)
	os.WriteFile(path, []byte(without), 0o640)
	if setup.UpdatesIn(pc.env) != setup.UpdatesUndecided {
		t.Fatal("a charter without the row is not undecided")
	}
	if _, err := said(t, func() error { return cmdUpdate(context.Background(), []string{"-auto", "no", "-env", pc.env}) }); err != nil {
		t.Fatal(err)
	}
	if got := setup.UpdatesIn(pc.env); got != setup.UpdatesOff {
		t.Errorf("after a no: %v", got)
	}

	// On a sealed charter where nobody can type the passphrase, a no that
	// changes nothing the charter means is no failure; a yes still is.
	os.WriteFile(path, []byte(without), 0o640)
	pins, ask := seal.PinDir, askPass
	seal.PinDir = t.TempDir()
	t.Cleanup(func() { seal.PinDir, askPass = pins, ask })
	if _, err := seal.Make(pc.env, "a long enough passphrase", false, noon); err != nil {
		t.Fatal(err)
	}
	askPass = func(string) (string, error) { return "", errors.New("nobody is there to type it") }
	out, err := said(t, func() error { return cmdUpdate(context.Background(), []string{"-auto", "no", "-env", pc.env}) })
	if err != nil || !strings.Contains(out, "already means that") || setup.UpdatesIn(pc.env) != setup.UpdatesUndecided {
		t.Errorf("a no without the passphrase: %v, %q", err, out)
	}
	if _, err := said(t, func() error { return cmdUpdate(context.Background(), []string{"-auto", "yes", "-env", pc.env}) }); err == nil {
		t.Error("a yes without the passphrase did not fail")
	}
	if c, _ := charter.Load(path); !c.Seal.Intact() {
		t.Errorf("the seal: %+v", c.Seal)
	}
}
