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
		found = found || (a.Host == "pc2" && a.Fixed && strings.Contains(a.Control.Title, "Odd C"))
	}
	if !found {
		t.Error("the record of acting alone does not list the fix")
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
}
