package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/remediate"
	"whitehat/internal/report"
)

// With finding_fixes: alone the round applies, on another host, the fix one
// press would apply: the most severe first, never a low finding, at most as
// often as it tries; and nothing without the rule or without remote_fixes:
// alone.
func TestFixFindingsAlone(t *testing.T) {
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	charter := func(rules string) {
		text := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| pc1 | windows | high | |\n| pc2 | windows | high | me@pc2.example |\n\n" +
			"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n" + rules
		os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(text), 0o640)
	}
	finding := func(name, sev, service string) string {
		return `{"key":"events/pc2/` + name + `","host":"pc2","severity":"` + sev + `","title":"` + name + `","fixes":[{"kind":"service-disable","target":"` + service + `"}]}`
	}
	at := time.Now().UTC().Add(-time.Hour)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), []byte(`{"environment":"lab","generated_at":"`+at.Format(time.RFC3339)+`","findings":[`+
		strings.Join([]string{finding("med", "medium", "Odd M"), finding("crit", "critical", "Odd C"), finding("low", "low", "Odd L"), finding("hard", "high", "Odd H")}, ",")+`]}`), 0o640)

	state := map[string]string{}
	for _, s := range []string{"Odd M", "Odd C", "Odd L", "Odd H"} {
		state[s] = `bad:start type Auto, runs C:\Temp\x.exe`
	}
	var order []string
	allRun = func(_ context.Context, command, target string) (string, error) {
		if strings.Contains(command, "Set-Service") {
			order = append(order, target)
			if target != "Odd H" {
				state[target] = "ok"
			}
			return "was:Auto\n", nil
		}
		return state[target] + "\n", nil
	}
	defer func() { allRun = nil }()
	ctx := context.Background()
	now := time.Now().UTC()

	charter("| auto_actions | safe |\n| remote_fixes | alone |\n")
	if d := fixFindings(ctx, env, "here", now); d.Fixed+d.Failed != 0 || len(order) != 0 {
		t.Fatalf("it fixed without the rule: %+v %v", d, order)
	}
	charter("| auto_actions | safe |\n| remote_fixes | ssh |\n| finding_fixes | alone |\n")
	if d := fixFindings(ctx, env, "here", now); d.Fixed+d.Failed != 0 {
		t.Fatalf("it fixed on another host without remote_fixes: alone: %+v", d)
	}
	charter("| auto_actions | safe |\n| remote_fixes | alone |\n| finding_fixes | alone |\n")
	if d := fixFindings(ctx, env, "admin", now); d.Fixed+d.Failed != 0 {
		t.Fatalf("the part for this computer reached another host: %+v", d)
	}
	d := fixFindings(ctx, env, "here", now)
	if d.Fixed != 2 || d.Failed != 1 || len(d.Hosts) != 1 || d.Hosts[0] != "pc2" {
		t.Fatalf("first pass: %+v", d)
	}
	if strings.Join(order, ",") != "Odd C,Odd H,Odd M" {
		t.Errorf("order, most severe first: %v", order)
	}
	found := false
	for _, a := range remediate.Alone(env, now.Add(-time.Minute)) {
		found = found || (a.Host == "pc2" && a.Fixed && strings.Contains(a.Control.Title, "Odd C") && a.Finding && a.Key == "events/pc2/crit")
	}
	if !found {
		t.Error("the record of acting alone does not list the fix")
	}
	// The note keeps what the fix answered, for the finding on the overview.
	if said := agent.LoadTries(env)[agent.TryID("pc2", "events/pc2/hard")].Said; !strings.Contains(said, "FAILED") || !strings.Contains(said, "Odd H") {
		t.Errorf("what the fix answered: %q", said)
	}
	// The round counts what is still to come as whitehat would do it: the two
	// fixed are gone, the low one is never done alone, and the one that did
	// not take waits for its next try.
	if s, err := report.AgentState(env, now.Add(time.Hour)); err != nil || s.Fixable != 0 || s.Later != 1 || len(s.Stuck) != 0 || s.Waiting != 0 {
		t.Errorf("round's count after the first pass: fixable %d, later %d, stuck %d (%v)", s.Fixable, s.Later, len(s.Stuck), err)
	}
	// The one that did not take is tried again six hours later, a day after
	// that, and then left for the owner.
	order = nil
	if d := fixFindings(ctx, env, "here", now.Add(time.Hour)); d.Fixed+d.Failed != 0 || len(order) != 0 {
		t.Errorf("tried again within the hour: %+v %v", d, order)
	}
	fixFindings(ctx, env, "here", now.Add(7*time.Hour))
	fixFindings(ctx, env, "here", now.Add(32*time.Hour))
	fixFindings(ctx, env, "here", now.Add(90*time.Hour))
	if strings.Join(order, ",") != "Odd H,Odd H" {
		t.Errorf("later tries: %v", order)
	}
	if !agent.LoadTries(env).Stuck("pc2", "events/pc2/hard") {
		t.Error("it is not noted as given up")
	}
	if s, err := report.AgentState(env, now.Add(91*time.Hour)); err != nil || s.Fixable+s.Later+s.Waiting != 0 || len(s.Stuck) != 1 {
		t.Errorf("a fix it gave up on is still counted as to come: fixable %d, later %d, waiting %d, stuck %d (%v)", s.Fixable, s.Later, s.Waiting, len(s.Stuck), err)
	}
	// Without remote_fixes: alone, another host's fixable finding waits for
	// the owner, and the round says so.
	os.Remove(filepath.Join(env, "agent", "fix-tries.json"))
	charter("| auto_actions | safe |\n| remote_fixes | ssh |\n| finding_fixes | alone |\n")
	if s, err := report.AgentState(env, now.Add(91*time.Hour)); err != nil || s.Waiting != 1 || s.Fixable+s.Later != 0 {
		t.Errorf("what waits for the owner: fixable %d, later %d, waiting %d (%v)", s.Fixable, s.Later, s.Waiting, err)
	}
}

// A fix that left everything it found alone on purpose (OpenSSH over SSH) is
// no failure, and nothing is fine that did not end fixed, fine or held.
func TestFineOrHeld(t *testing.T) {
	r := func(states ...string) []remediate.Result {
		var out []remediate.Result
		for _, s := range states {
			out = append(out, remediate.Result{State: s})
		}
		return out
	}
	if !fineOrHeld(r(remediate.Held)) || !fineOrHeld(r("fixed", remediate.Held, "ok")) {
		t.Error("held is taken for a failure")
	}
	if fineOrHeld(nil) || fineOrHeld(r(remediate.Held, "failed")) || fineOrHeld(r("error")) || fineOrHeld(r("stuck")) {
		t.Error("a failure is taken for fine")
	}
	if allFine(r(remediate.Held)) {
		t.Error("held counts as fine, so it would be tried again every hour")
	}
}
