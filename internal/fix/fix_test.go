package fix

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/llm"
	"whitehat/internal/snapshot"
)

var now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// environment writes a charter and one assessment into a new folder.
func environment(t *testing.T, rules string, findings ...assess.Finding) string {
	t.Helper()
	env := t.TempDir()
	charter := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n# Charter\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| here | windows | high | |\n| there | windows | high | me@100.64.0.9 |\n| nossh | windows | low | |\n| tux | linux | low | me@100.64.0.8 |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n" + rules
	if err := os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(charter), 0o640); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	b, _ := json.Marshal(map[string]any{"generated_at": now, "findings": findings})
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), b, 0o640)
	return env
}

func svc(host string) assess.Finding {
	return assess.Finding{Key: "events/" + host + "/service-path", Host: host, Severity: "high", Title: "odd service on " + host,
		Fixes: []assess.Fix{{Kind: "service-disable", Target: "Odd Service"}, {Kind: "service-disable", Target: "x'; calc; '"}, {Kind: "file-delete", Target: `C:\x`}}}
}

func TestPlan(t *testing.T) {
	bare := assess.Finding{Key: "banner/here", Host: "here", Severity: "info", Title: "no banner"}
	all := []assess.Finding{svc("here"), svc("there"), svc("nossh"), svc("tux"), bare}

	// auto_actions none: nothing, anywhere.
	env := environment(t, "| auto_actions | none |\n", all...)
	if p, err := For(env, "events/here/service-path", "here"); err != nil || !strings.Contains(p.Blocked, "auto_actions") {
		t.Errorf("none: %v %+v", err, p)
	}

	// approve: this computer only. Of the three fixes the finding names, only
	// the one whitehat knows and whose target is a plain name becomes a step.
	env = environment(t, "| auto_actions | approve |\n", all...)
	p, err := For(env, "events/here/service-path", "here")
	if err != nil || p.Blocked != "" || !p.Local || len(p.Steps) != 1 || p.Steps[0].Target != "Odd Service" {
		t.Fatalf("local plan: %v %+v", err, p)
	}
	if p, _ := For(env, "events/there/service-path", "here"); !strings.Contains(p.Blocked, "remote_fixes") {
		t.Errorf("another host without remote_fixes: %q", p.Blocked)
	}
	if p, _ := For(env, "banner/here", "here"); !p.NoFix {
		t.Errorf("a finding with no fix: %+v", p)
	}
	for _, bad := range []string{"", "../x", "events/here/../../x", "Events/Here", "a b", "x;y"} {
		if _, err := For(env, bad, "here"); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
	if _, err := For(env, "events/gone/service-path", "here"); err == nil {
		t.Error("a finding that is not in the newest assessment was planned")
	}

	// remote_fixes ssh: a Windows host with an ssh column, and nothing else.
	env = environment(t, "| auto_actions | approve |\n| remote_fixes | ssh |\n", all...)
	if p, _ := For(env, "events/there/service-path", "here"); p.Blocked != "" || p.Local || p.Dest != "me@100.64.0.9" {
		t.Errorf("remote plan: %+v", p)
	}
	if p, _ := For(env, "events/nossh/service-path", "here"); !strings.Contains(p.Blocked, "ssh column") {
		t.Errorf("no ssh column: %q", p.Blocked)
	}
	if p, _ := For(env, "events/tux/service-path", "here"); !strings.Contains(p.Blocked, "Windows") {
		t.Errorf("linux host: %q", p.Blocked)
	}

	// Apply runs the compiled-in commands through the runner and logs.
	p, _ = For(env, "events/there/service-path", "here")
	state := `bad:start type Auto, runs C:\Users\x\AppData\Local\Temp\odd.exe`
	var targets []string
	run := func(_ context.Context, command, target string) (string, error) {
		targets = append(targets, target)
		if strings.Contains(command, "Set-Service") {
			state = "ok"
			return "was:Auto\n", nil
		}
		return state + "\n", nil
	}
	res, err := p.Apply(context.Background(), Options{LogDir: env, Now: now, Run: run})
	if err != nil || len(res) != 1 || res[0].State != "fixed" {
		t.Fatalf("apply: %v %+v", err, res)
	}
	for _, tg := range targets {
		if tg != "Odd Service" {
			t.Errorf("a command was given the target %q", tg)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(env, "remediation-log.jsonl")); !strings.Contains(string(b), `"host":"there"`) {
		t.Errorf("log: %s", b)
	}
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now, Run: run}); len(lines) != 1 || !strings.HasPrefix(lines[0], "[undone]") {
		t.Errorf("undo: %v", lines)
	}
}

func TestScreen(t *testing.T) {
	for _, ok := range []string{
		`Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name legalnoticecaption -Value 'Notice'`,
		`Disable-ScheduledTask -TaskName 'Some Task'`,
		`Set-Service -Name Spooler -StartupType Disabled`,
		`Enable-BitLocker -MountPoint 'S:' -RecoveryPasswordProtector`,
	} {
		if err := Screen(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", strings.Repeat("a", 301), "Get-Date\nGet-Date", "Get-Date; Get-Date", "Get-Service | Stop-Service", "Get-Date > C:\\x",
		`Remove-Item C:\Users -Recurse`, "del C:\\x", "Format-Volume -DriveLetter C", "Uninstall-Package x", "Clear-EventLog Security",
		"Stop-Process -Name MsMpEng", "Restart-Computer",
		"wevtutil cl Security", "auditpol /clear /y", "reg delete HKLM\\SOFTWARE\\x /f", "reg.exe add HKLM\\SOFTWARE\\x /v y /d 1", "Disable-BitLocker -MountPoint C:", "manage-bde -off C:",
		"Set-Service -Name WinDefend -StartupType Disabled", "Stop-Service mpssvc", "Stop-Service -Name EventLog -Force", "Set-Service osqueryd -StartupType Manual",
		"Set-NetFirewallProfile -All -DefaultInboundAction Allow", "Enable-PSRemoting -Force", "Set-NetFirewallRule -Name x -Action Allow", "Enable-NetFirewallRule -DisplayGroup 'Remote Desktop'",
		"Invoke-WebRequest http://x/y", "iwr x", "(New-Object Net.WebClient).DownloadString('x')", `Copy-Item x \\host\share`,
		"Invoke-Expression $x", "iex 'x'", "powershell -EncodedCommand AAAA", "Start-Process calc", "cmd /c calc", "$(calc)", "Get-Date `n calc",
		"New-LocalUser evil", "net user evil P@ss /add", "Add-LocalGroupMember Administrators evil", "Set-ExecutionPolicy Bypass",
		"Set-MpPreference -DisableRealtimeMonitoring $true", "Add-MpPreference -ExclusionPath C:\\", "Set-NetFirewallProfile -All -Enabled False -Name firewall",
		`Set-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -Name EnableLUA -Value 0`,
		"Set-Content C:\\x 'y'", "icacls C:\\ /grant Everyone:F", "Get-Date \u2014 x",
		// A program or a script of somebody's own, and words built out of pieces.
		`C:\Users\Public\helper.exe /fix`, `. C:\ProgramData\x\fix.ps1`, `. ('Remo'+'ve-Item') C:\x -Recurse`, `Set-Service -Name ('Spo'+'oler') -StartupType Disabled`, "Get-Date", "helper /fix",
		// Registry places that start programs or guard the computer.
		`Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name DisableAntiSpyware -Value 1`,
		`Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0`,
		`Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name x -Value 'C:\x.exe'`,
		// What a model once drafted for an old Git: the version Windows shows, not the program.
		`Set-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\git' -Name 'DisplayVersion' -Value '2.56.1'`,
		`Set-ItemProperty -Path 'HKLM:\Software\X' -Name DisplayVersion -Value 9`, `Set-ItemProperty -Path 'HKLM:\Software\X' -Name Version -Value '2.0'`,
	} {
		if Screen(bad) == nil {
			t.Errorf("%q passed the screen", bad)
		}
	}
}

func TestProposal(t *testing.T) {
	bare := assess.Finding{Key: "banner/here", Host: "here", Severity: "info", Title: "no banner", Detail: "d", Recommendation: "r"}
	good := `Set-ItemProperty -Path 'HKLM:\X' -Name legalnoticecaption -Value 'Notice'`
	ask := func(cmd string) Asker {
		return func(context.Context, assess.Finding) (llm.Draft, error) {
			return llm.Draft{Command: cmd, Undo: "Remove-Item C:\\ -Recurse", Why: "sets the notice"}, nil
		}
	}
	ctx := context.Background()

	// Off by default, even with auto_actions approve.
	env := environment(t, "| auto_actions | approve |\n", bare, svc("here"))
	if _, _, err := Draft(ctx, env, "banner/here", "here", "m", ask(good), now); err == nil || !strings.Contains(err.Error(), "model_fixes") {
		t.Errorf("model_fixes off: %v", err)
	}

	env = environment(t, "| auto_actions | approve |\n| model_fixes | approve |\n", bare, svc("here"))
	if _, _, err := Draft(ctx, env, "events/here/service-path", "here", "m", ask(good), now); err == nil {
		t.Error("a draft was made for a finding that has a built-in fix")
	}
	// A refused draft is named by its reason only. Shown, it was once taken
	// for advice and run by hand.
	if _, _, err := Draft(ctx, env, "banner/here", "here", "m", ask("Remove-Item C:\\Users -Recurse"), now); err == nil || !strings.Contains(err.Error(), "deletes") ||
		strings.Contains(err.Error(), "Remove-Item") || !strings.Contains(err.Error(), "not shown") {
		t.Errorf("a deleting draft: %v", err)
	}
	// An installed program a CVE record names carries whitehat's own updater:
	// a plan with one step that is given the time an installation needs.
	named := assess.Finding{Key: "programs/here/versions", Host: "here", Category: "package-vulns", Severity: "medium", Title: "old Git", Fixes: []assess.Fix{{Kind: "control", Target: "program-updates"}}, FixesPartial: true}
	envNamed := environment(t, "| auto_actions | approve |\n| model_fixes | approve |\n", named)
	if pl, err := For(envNamed, "programs/here/versions", "here"); err != nil || pl.NoFix || pl.Blocked != "" || len(pl.Steps) != 1 || pl.Minutes() != 50 {
		t.Errorf("plan for an old program: %v %+v", err, pl)
	}
	if _, _, err := Draft(ctx, envNamed, "programs/here/versions", "here", "m", ask(good), now); err == nil || !strings.Contains(err.Error(), "built-in fix") {
		t.Errorf("a draft for a finding with whitehat's own updater: %v", err)
	}
	// A finding that needs a newer version of a program: no model is asked.
	old := assess.Finding{Key: "programs/here/versions", Host: "here", Category: "package-vulns", Severity: "medium", Title: "old Git", Recommendation: "Update Git from its own updater."}
	envOld := environment(t, "| auto_actions | approve |\n| model_fixes | approve |\n", old)
	asked := false
	_, _, err := Draft(ctx, envOld, "programs/here/versions", "here", "m", func(context.Context, assess.Finding) (llm.Draft, error) {
		asked = true
		return llm.Draft{Command: good}, nil
	}, now)
	if err == nil || asked || !strings.Contains(err.Error(), "Update Git from its own updater.") {
		t.Errorf("a finding fixed by an update: asked %v, %v", asked, err)
	}
	if _, _, err := Draft(ctx, env, "banner/here", "here", "m", ask(""), now); err == nil {
		t.Error("an empty draft was offered")
	}
	if _, _, err := Draft(ctx, env, "banner/here", "here", "m", func(context.Context, assess.Finding) (llm.Draft, error) { return llm.Draft{}, errors.New("down") }, now); err == nil {
		t.Error("a model that did not answer produced a draft")
	}

	pr, p, err := Draft(ctx, env, "banner/here", "here", "m", ask(good), now)
	if err != nil || pr.Command != good || pr.Undo != "" { // the undo line failed the screen, so it is dropped
		t.Fatalf("draft: %v %+v", err, pr)
	}
	if text := pr.Describe(p); !strings.Contains(text, good) || !strings.Contains(text, "did not write it") {
		t.Errorf("the person is not shown the command: %s", text)
	}

	// What runs is what was shown.
	if _, err := LoadProposal(env, pr.ID, strings.Repeat("0", 64)); err == nil {
		t.Error("a proposal was loaded under another hash")
	}
	if _, err := LoadProposal(env, "../CHARTER", pr.SHA256); err == nil {
		t.Error("a path was accepted as a proposal")
	}
	file := filepath.Join(env, "proposals", pr.ID+".json")
	orig, _ := os.ReadFile(file)
	os.WriteFile(file, []byte(strings.Replace(string(orig), "legalnoticecaption", "somethingelse", 1)), 0o640)
	if _, err := LoadProposal(env, pr.ID, pr.SHA256); err == nil {
		t.Error("a proposal changed on disk after it was shown was loaded")
	}
	os.WriteFile(file, orig, 0o640)
	got, err := LoadProposal(env, pr.ID, pr.SHA256)
	if err != nil {
		t.Fatal(err)
	}

	var ran []string
	run := func(_ context.Context, command, _ string) (string, error) {
		ran = append(ran, command)
		return "done\n", nil
	}
	if _, err := got.Run(ctx, env, "here", Options{LogDir: env, Now: now.Add(25 * time.Hour), Run: run}); err == nil {
		t.Error("a day-old proposal ran")
	}
	if out, err := got.Run(ctx, env, "here", Options{LogDir: env, Now: now, Run: run}); err != nil || out != "done\n" || len(ran) != 1 || ran[0] != good {
		t.Errorf("run: %v %q %v", err, out, ran)
	}
	if b, _ := os.ReadFile(filepath.Join(env, "remediation-log.jsonl")); !strings.Contains(string(b), "legalnoticecaption") || !strings.Contains(string(b), `"control":"model:m"`) {
		t.Errorf("log: %s", b)
	}

	// The charter is read again at run time.
	env2 := environment(t, "| auto_actions | approve |\n", bare)
	os.MkdirAll(filepath.Join(env2, "proposals"), 0o750)
	os.WriteFile(filepath.Join(env2, "proposals", pr.ID+".json"), orig, 0o640)
	got2, _ := LoadProposal(env2, pr.ID, pr.SHA256)
	if _, err := got2.Run(ctx, env2, "here", Options{LogDir: env2, Now: now, Run: run}); err == nil || len(ran) != 1 {
		t.Errorf("a proposal ran although the charter no longer allows it: %v", err)
	}
}

// inventory writes one snapshot of a Windows host into the environment.
func inventory(t *testing.T, env, host string) {
	t.Helper()
	s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: host, Platform: "windows", CollectedAt: now.Add(-time.Hour), Tables: map[string]snapshot.Table{
		"services": {Source: "osquery", Rows: []map[string]string{
			{"name": "OddSvc", "display_name": "Odd Service"},
			{"name": "WinDefend", "display_name": "Microsoft Defender Antivirus Service"},
		}},
		"scheduled_tasks": {Source: "osquery", Rows: []map[string]string{{"name": "Odd", "path": `\Odd\Task`}}},
	}}
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	if err := s.Save(filepath.Join(env, "inventory", host+"-20261202T110000Z.json")); err != nil {
		t.Fatal(err)
	}
}

// A model may point at a built-in fix. It writes no command, and what it
// points at is checked against the catalogue, the charter and the inventory.
func TestChoose(t *testing.T) {
	bare := assess.Finding{Key: "change/here/listeners", Host: "here", Severity: "medium", Title: "new port"}
	ctx := context.Background()
	choose := func(env, key, kind, target string) (*Proposal, *Plan, error) {
		return Choose(env, key, "here", "m", kind, target, "because", now)
	}

	env := environment(t, "| auto_actions | approve |\n", bare, svc("here"))
	inventory(t, env, "here")
	if _, _, err := choose(env, "change/here/listeners", "service-disable", "OddSvc"); err == nil || !strings.Contains(err.Error(), "model_fixes") {
		t.Errorf("model_fixes off: %v", err)
	}
	env = environment(t, "| auto_actions | none |\n| model_fixes | approve |\n", bare)
	inventory(t, env, "here")
	if _, _, err := choose(env, "change/here/listeners", "service-disable", "OddSvc"); err == nil {
		t.Error("a choice was taken although the charter says auto_actions: none")
	}

	env = environment(t, "| auto_actions | approve |\n| model_fixes | approve |\n", bare, svc("here"))
	inventory(t, env, "here")
	if _, _, err := choose(env, "events/here/service-path", "service-disable", "OddSvc"); err == nil {
		t.Error("a choice was taken for a finding that has a built-in fix")
	}
	for _, bad := range [][2]string{
		{"file-delete", `C:\x`}, {"", ""}, {"service-disable", "x'; calc; '"}, // not in the catalogue, or not a name
		{"service-disable", "Made Up"}, {"task-disable", `\No\Such`}, // not in the inventory
		{"service-disable", "WinDefend"}, {"service-disable", "Microsoft Defender Antivirus Service"}, {"service-disable", "sshd"}, // protects or records
		{"control", "env-acl"}, {"control", "no-such"}, // only by name, or unknown
	} {
		if _, _, err := choose(env, "change/here/listeners", bad[0], bad[1]); err == nil {
			t.Errorf("the choice %s %q was taken", bad[0], bad[1])
		}
	}
	if files, _ := filepath.Glob(filepath.Join(env, "proposals", "*.json")); len(files) != 0 {
		t.Errorf("a refused choice was stored: %v", files)
	}

	for _, ok := range [][2]string{{"control", "firewall-on"}, {"task-disable", `\Odd\Task`}, {"signin-notice", "default"}, {"service-disable", "Odd Service"}} {
		if _, _, err := choose(env, "change/here/listeners", ok[0], ok[1]); err != nil {
			t.Errorf("the choice %s %q was refused: %v", ok[0], ok[1], err)
		}
	}
	pr, p, err := choose(env, "change/here/listeners", "service-disable", "OddSvc")
	if err != nil || pr.Command != "" || pr.Kind != "service-disable" {
		t.Fatalf("choose: %v %+v", err, pr)
	}
	if text := pr.Describe(p); !strings.Contains(text, "Disable the service OddSvc") || !strings.Contains(text, "wrote no command") || !strings.Contains(text, "-undo -proposal "+pr.ID) {
		t.Errorf("the person is not shown the fix: %s", text)
	}

	// What runs is what was shown.
	if _, err := LoadProposal(env, pr.ID, strings.Repeat("0", 64)); err == nil {
		t.Error("a choice was loaded under another hash")
	}
	file := filepath.Join(env, "proposals", pr.ID+".json")
	orig, _ := os.ReadFile(file)
	for _, change := range [][2]string{{"OddSvc", "WinDefend"}, {`"kind": "service-disable"`, `"kind": "service-disable", "command": "calc"`}} {
		os.WriteFile(file, []byte(strings.Replace(string(orig), change[0], change[1], 1)), 0o640)
		if _, err := LoadProposal(env, pr.ID, pr.SHA256); err == nil {
			t.Errorf("a choice changed on disk (%s) was loaded", change[1])
		}
		if _, err := LoadChoice(env, pr.ID); err == nil {
			t.Errorf("a choice changed on disk (%s) could be undone", change[1])
		}
	}
	os.WriteFile(file, orig, 0o640)
	got, err := LoadProposal(env, pr.ID, pr.SHA256)
	if err != nil {
		t.Fatal(err)
	}

	// It runs whitehat's own commands, with the name in the target only.
	state := `bad:start type Auto, runs C:\Users\x\AppData\Local\Temp\odd.exe`
	var commands, targets []string
	run := func(_ context.Context, command, target string) (string, error) {
		commands, targets = append(commands, command), append(targets, target)
		switch {
		case strings.Contains(command, "-StartupType Disabled"):
			state = "ok"
			return "was:Auto\n", nil
		case strings.Contains(command, "-StartupType Automatic"):
			state = "bad:back"
		}
		return state + "\n", nil
	}
	out, err := got.Run(ctx, env, "here", Options{LogDir: env, Now: now, Run: run})
	if err != nil || !strings.Contains(out, "[fixed]") {
		t.Fatalf("run: %v %q", err, out)
	}
	for i, c := range commands {
		if strings.Contains(c, "OddSvc") || targets[i] != "OddSvc" {
			t.Errorf("the name reached a command line, or the target is wrong: %q %q", c, targets[i])
		}
	}
	if b, _ := os.ReadFile(filepath.Join(env, "remediation-log.jsonl")); !strings.Contains(string(b), "chosen by model:m") || !strings.Contains(string(b), `"target":"OddSvc"`) {
		t.Errorf("log: %s", b)
	}

	// The compiled-in fix has the last word: a thing that is not as its own
	// check requires is left alone, whatever the model chose.
	pr2, _, _ := choose(env, "change/here/listeners", "service-disable", "OddSvc")
	got2, _ := LoadProposal(env, pr2.ID, pr2.SHA256)
	n := len(commands)
	skip := func(_ context.Context, command, _ string) (string, error) {
		commands = append(commands, command)
		return "skip:it does not run from a temporary or per-user folder\n", nil
	}
	if out, _ := got2.Run(ctx, env, "here", Options{LogDir: env, Now: now, Run: skip}); !strings.Contains(out, "[left alone]") || len(commands) != n+1 {
		t.Errorf("a skipped fix: %q, %d commands", out, len(commands)-n)
	}

	// Undo goes by the log.
	c, err := LoadChoice(env, pr.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UndoChoice(ctx, env, "here", Options{LogDir: env, Now: now, Run: run}); err != nil || state != "bad:back" {
		t.Errorf("undo: %v, state %q", err, state)
	}
	if d, _, _ := Draft(ctx, env, "change/here/listeners", "here", "m", func(context.Context, assess.Finding) (llm.Draft, error) {
		return llm.Draft{Command: "Set-Service -Name Spooler -StartupType Disabled"}, nil
	}, now); d == nil {
		t.Fatal("no draft")
	} else if _, err := LoadChoice(env, d.ID); err == nil {
		t.Error("a drafted command was accepted as a choice to undo")
	}

	// The charter is read again at run time.
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(strings.Replace(readFile(t, filepath.Join(env, "CHARTER.md")), "| model_fixes | approve |\n", "", 1)), 0o640)
	pr3 := *got
	if _, err := pr3.Run(ctx, env, "here", Options{LogDir: env, Now: now, Run: run}); err == nil {
		t.Error("a choice ran although the charter no longer allows it")
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The Python fix runs as the person, on the computer itself: a plan for this
// computer goes ahead, one for another host does not even where the charter
// allows fixes over SSH, and a model may not choose it.
func TestPlanAsYou(t *testing.T) {
	py := func(host string) assess.Finding {
		return assess.Finding{Key: "programs/" + host + "/python-3.12", Host: host, Severity: "medium", Title: "Python 3.12 on " + host,
			Fixes: []assess.Fix{{Kind: "python-line", Target: "3.12"}}}
	}
	mixed := assess.Finding{Key: "programs/here/mixed", Host: "here", Severity: "medium", Title: "mixed",
		Fixes: []assess.Fix{{Kind: "python-line", Target: "3.12"}, {Kind: "control", Target: "program-updates"}}}
	env := environment(t, "| auto_actions | approve |\n| remote_fixes | ssh |\n", py("here"), py("there"), mixed)
	p, err := For(env, "programs/here/python-3.12", "here")
	if err != nil || p.Blocked != "" || !p.AsYou || !p.Local || len(p.Steps) != 1 || p.Minutes() != 20 {
		t.Fatalf("local: %v %+v", err, p)
	}
	if d := p.Describe(); !strings.Contains(d, "runs as you, without administrator rights") || strings.Contains(d, "Nothing is deleted") || strings.Contains(d, "-undo") {
		t.Errorf("describe:\n%s", d)
	}
	if p, _ := For(env, "programs/there/python-3.12", "here"); !p.AsYou || !strings.Contains(p.Blocked, "on there itself") {
		t.Errorf("another host: %+v", p)
	}
	if p, _ := For(env, "programs/here/mixed", "here"); !strings.Contains(p.Blocked, "mixes fixes") {
		t.Errorf("mixed: %q", p.Blocked)
	}
	if err := p.checkChoice(env, "python-line", "3.12", now); err == nil || !strings.Contains(err.Error(), "presses Fix this") {
		t.Errorf("a model may choose it: %v", err)
	}
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now, Run: func(context.Context, string, string) (string, error) {
		t.Error("undo ran a command")
		return "", nil
	}}); len(lines) != 1 || !strings.Contains(lines[0], "cannot undo") {
		t.Errorf("undo: %v", lines)
	}
}

// What a person reads before agreeing is in words: no command, what each
// updater will touch (Chocolatey all it installed), and that an update or a
// protection switched on is not undone. The commands are there on request.
func TestDescribeInWords(t *testing.T) {
	libs := assess.Finding{Key: "built/here/modules", Host: "here", Severity: "medium", Title: "libraries",
		Fixes: []assess.Fix{{Kind: "control", Target: "program-updates"}, {Kind: "control", Target: "maker-updates"}, {Kind: "control", Target: "choco-updates"}}}
	fw := assess.Finding{Key: "firewall/here/off", Host: "here", Severity: "high", Title: "firewall",
		Fixes: []assess.Fix{{Kind: "control", Target: "firewall-on"}, {Kind: "control", Target: "firewall-inbound"}}}
	env := environment(t, "| auto_actions | approve |\n", libs, fw, svc("here"))

	p, err := For(env, "built/here/modules", "here")
	if err != nil || len(p.Steps) != 3 {
		t.Fatalf("plan: %v %+v", err, p)
	}
	d := p.Describe()
	for _, bad := range []string{"runs:", "$w", "upgrade all", "Get-AppxPackage", "can be undone", "Nothing is deleted"} {
		if strings.Contains(d, bad) {
			t.Errorf("the description has %q:\n%s", bad, d)
		}
	}
	for _, want := range []string{"every program it installed, not only the ones this finding names", "An update, once installed, stays"} {
		if !strings.Contains(d, want) {
			t.Errorf("the description lacks %q:\n%s", want, d)
		}
	}
	if c := p.Commands(); !strings.Contains(c, "upgrade all") || !strings.Contains(c, "3. ") {
		t.Errorf("commands:\n%s", c)
	}

	// Protections switched on are not undone either, and it says so.
	p, _ = For(env, "firewall/here/off", "here")
	if d := p.Describe(); !strings.Contains(d, "A protection it switches on stays on") || strings.Contains(d, "-undo") {
		t.Errorf("firewall:\n%s", d)
	}
	// A targeted fix can be, and says how; its target is passed apart from
	// its command.
	p, _ = For(env, "events/here/service-path", "here")
	if d := p.Describe(); !strings.Contains(d, "Nothing is deleted") || !strings.Contains(d, "-undo -key events/here/service-path") {
		t.Errorf("service:\n%s", d)
	}
	if c := p.Commands(); !strings.Contains(c, "$env:WHITEHAT_TARGET = 'Odd Service'; ") {
		t.Errorf("service commands:\n%s", c)
	}
}
