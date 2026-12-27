package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/remediate"
)

// winget's run is not a fix that "did not hold" because a finding it covers
// only in part is still there; a protection that is off again is.
func TestFollowupsOngoing(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| h1 | windows | high |\n"), 0o640)
	save := func(name string, at time.Time, fs ...assess.Finding) {
		b, _ := json.Marshal(pastRun{Environment: "lab", At: at, Findings: fs})
		os.WriteFile(filepath.Join(env, "reports", name+"-findings.json"), b, 0o640)
	}
	libs := assess.Finding{Key: "built/h1/modules", Host: "h1", Severity: "medium", Title: "2 programs on h1 have libraries inside with published weaknesses",
		Fixes: []assess.Fix{{Kind: "control", Target: "program-updates"}}, FixesPartial: true}
	sc := assess.Finding{Key: "windows/h1/security-center", Host: "h1", Severity: "high", Title: "Windows Security reports problems on h1",
		Fixes: []assess.Fix{{Kind: "control", Target: "firewall-on"}}, FixesPartial: true}
	os.WriteFile(filepath.Join(env, "inventory", "h1-20261202T103000Z.json"), []byte("{}"), 0o640)
	const log = `{"at":"2026-12-02T10:00:00Z","control":"program-updates","host":"h1","action":"fix","outcome":"fixed","mode":"asked"}` + "\n" +
		`{"at":"2026-12-02T10:01:00Z","control":"firewall-on","host":"h1","action":"fix","outcome":"fixed","mode":"asked"}` + "\n"
	os.WriteFile(filepath.Join(env, "remediation-log.jsonl"), []byte(log), 0o640)
	save("2026-12-02T1100Z", now.Add(-time.Hour), libs, sc)
	state := map[string]Followup{}
	for _, f := range Followups(env, "h1", now) {
		state[f.Target] = f
	}
	if f := state["program-updates"]; f.State != "ran" || !strings.Contains(f.Text, "covers only part of the finding \"2 programs on h1") {
		t.Errorf("winget: %+v", f)
	}
	if v := followView([]Followup{state["program-updates"]}); v[0].Class != "note" || v[0].Word != "ran, part left" {
		t.Errorf("winget's run shown as %q %q", v[0].Class, v[0].Word)
	}
	if f := state["firewall-on"]; f.State != "back" || f.Key != sc.Key {
		t.Errorf("firewall: %+v", f)
	}
	st, err := AgentState(env, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range agent.Needs(st, true) {
		if n.Kind == "fix-back" && strings.Contains(n.Text, "winget") {
			t.Errorf("winget's run counted as a fix that did not hold: %+v", n)
		}
	}
}

// The finding about an attacker's address stays for 30 days after the last
// contact. That is no sign that the block of the address did not hold; a
// contact after the block is.
func TestFollowupsBlock(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "inventory", "h1-20261202T103000Z.json"), []byte("{}"), 0o640)
	remediate.LogBlock(env, now.Add(-2*time.Hour), "11.2.3.4", "h1", "", remediate.ModeAlone, time.Time{})
	for last, want := range map[string]string{"2026-12-02T10:00:00Z": "ran", "2026-12-02T10:20:00Z": "back", "": "back"} {
		f := assess.Finding{Key: "badaddr/h1/11.2.3.4", Host: "h1", Severity: "critical", Title: "h1 was in contact with 11.2.3.4", FixesPartial: true,
			Fixes: []assess.Fix{{Kind: remediate.BlockKind, Target: "11.2.3.4"}}, Facts: map[string]string{"last": last}}
		b, _ := json.Marshal(pastRun{Environment: "lab", At: now.Add(-time.Hour), Findings: []assess.Finding{f}})
		os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1100Z-findings.json"), b, 0o640)
		if fs := Followups(env, "h1", now); len(fs) != 1 || fs[0].State != want {
			t.Errorf("last contact %q: %+v, want %s", last, fs, want)
		}
	}
}

// A fix is followed until an inventory collected after it has been assessed:
// then it either held or did not.
func TestFollowups(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| h1 | windows | high |\n| h2 | windows | high |\n"), 0o640)
	save := func(name string, at time.Time, fs ...assess.Finding) {
		b, _ := json.Marshal(pastRun{Environment: "lab", At: at, Findings: fs})
		os.WriteFile(filepath.Join(env, "reports", name+"-findings.json"), b, 0o640)
	}
	wall := assess.Finding{Key: "firewall/h1/off", Host: "h1", Severity: "high", Title: "The firewall is off", Fixes: []assess.Fix{{Kind: "control", Target: "firewall-on"}}}
	save("2026-12-02T0900Z", now.Add(-3*time.Hour), wall)
	os.WriteFile(filepath.Join(env, "inventory", "h1-20261202T083000Z.json"), []byte("{}"), 0o640)
	const log = `{"at":"2026-12-02T10:00:00Z","control":"firewall-on","host":"h1","action":"fix","outcome":"fixed","mode":"unattended"}` + "\n" +
		`{"at":"2026-12-02T10:01:00Z","control":"task-disable","target":"\\Odd","host":"h2","action":"fix","outcome":"fixed","mode":"asked"}` + "\n" +
		`{"at":"2026-12-02T10:02:00Z","control":"task-disable","target":"\\Odd","host":"h2","action":"undo","outcome":"undone","mode":"asked"}` + "\n" +
		`{"at":"2026-12-02T10:03:00Z","control":"uac-on","host":"h1","action":"fix","outcome":"already","mode":"asked"}` + "\n" +
		`{"at":"2026-12-02T10:04:00Z","control":"no-such-control","host":"h1","action":"fix","outcome":"fixed","mode":"asked"}` + "\n"
	os.WriteFile(filepath.Join(env, "remediation-log.jsonl"), []byte(log), 0o640)
	one := func(want string) Followup {
		t.Helper()
		fs := Followups(env, "h1", now)
		// The undone fix, the one that changed nothing and the unknown name are not followed.
		if len(fs) != 1 || fs[0].Host != "h1" || fs[0].Target != "firewall-on" || !fs[0].Alone || fs[0].State != want {
			t.Fatalf("want one fix in state %q, got %+v", want, fs)
		}
		return fs[0]
	}
	if f := one("waiting"); !strings.Contains(f.Text, "No inventory of h1 has been collected since") {
		t.Errorf("waiting: %s", f.Text)
	}
	if at := Unconfirmed(env, "h1", now)["h1"]; !at.Equal(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("the fix that waits: %v", at)
	}
	// An inventory after the fix, not assessed yet.
	os.WriteFile(filepath.Join(env, "inventory", "h1-20261202T103000Z.json"), []byte("{}"), 0o640)
	if f := one("waiting"); !strings.Contains(f.Text, "The next assessment will say") {
		t.Errorf("collected, not assessed: %s", f.Text)
	}
	// Assessed, and the finding is gone.
	save("2026-12-02T1100Z", now.Add(-time.Hour))
	one("held")
	if got := Unconfirmed(env, "h1", now); len(got) != 0 {
		t.Errorf("a fix that held still waits: %v", got)
	}
	out, err := DashboardHTML(env, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p := string(out); !strings.Contains(p, "Did the fixes hold?") || !strings.Contains(p, `<span class="pill good">held</span>`) || !strings.Contains(p, "by whitehat alone") {
		t.Error("the page does not show the fix that held")
	}
	// Assessed, and the finding is still there.
	save("2026-12-02T1100Z", now.Add(-time.Hour), wall)
	if f := one("back"); f.Key != "firewall/h1/off" || !strings.Contains(f.Text, "Did not hold") {
		t.Errorf("back: %+v", f)
	}
	// The agent's list leads with it, and asks for the host that has no inventory.
	st, err := AgentState(env, now)
	if err != nil {
		t.Fatal(err)
	}
	needs := agent.Needs(st, true)
	if len(needs) < 2 || needs[0].Kind != "fix-back" || needs[0].Host != "h1" {
		t.Fatalf("needs: %+v", needs)
	}
	seen := false
	for _, n := range needs {
		seen = seen || (n.Kind == "collect" && n.Host == "h2")
	}
	if !seen {
		t.Errorf("no request to collect h2: %+v", needs)
	}
	out, _ = DashboardHTML(env, now, nil)
	if p := string(out); !strings.Contains(p, "The agent's list") || !strings.Contains(p, "A fix did not hold on h1") || !strings.Contains(p, "No round has been made yet") {
		t.Error("the page does not show the agent's list")
	}
	(&agent.Round{At: now.Add(-30 * time.Hour), Steps: []agent.Step{{ID: "assess", Why: "an inventory arrived", OK: true}}}).Save(env)
	out, _ = DashboardHTML(env, now, nil)
	if p := string(out); !strings.Contains(p, "By itself it assessed the inventories") || !strings.Contains(p, "more than a day ago") {
		t.Error("the page does not show the last round")
	}
}
