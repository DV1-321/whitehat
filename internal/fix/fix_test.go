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
	if _, _, err := Draft(ctx, env, "banner/here", "here", "m", ask("Remove-Item C:\\Users -Recurse"), now); err == nil || !strings.Contains(err.Error(), "deletes") {
		t.Errorf("a deleting draft: %v", err)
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
