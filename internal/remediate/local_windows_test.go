package remediate

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unicode/utf16"

	"whitehat/internal/scan"
	"whitehat/internal/winps"
)

// Every command, here and over SSH, looks for modules in Windows PowerShell's
// own folder only, never in the account's Documents folder (see winps).
func TestModulesFromWindowsOnly(t *testing.T) {
	out, err := Local(context.Background(), "$env:PSModulePath", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.ToLower(strings.TrimSpace(out)); strings.Contains(got, ";") || !strings.HasSuffix(got, `\windowspowershell\v1.0\modules`) {
		t.Errorf("PSModulePath in a command: %q", got)
	}
	if s := remoteScript("Get-Date", `C:\env`); !strings.HasPrefix(s, winps.Prefix) {
		t.Errorf("a command sent over SSH does not begin with the prefix: %.80q", s)
	}
	// Nor does the line that reads it on the far side.
	_, enc, _ := strings.Cut(remoteBoot, " -EncodedCommand ")
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(b)%2 != 0 {
		t.Fatal(err)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	if s := string(utf16.Decode(u)); !strings.HasPrefix(s, winps.Prefix) {
		t.Errorf("the far side's command line does not begin with the prefix: %.80q", s)
	}
}

// The far side's command line is short and the same for every command; the
// script, however long, comes on standard input. Run as Windows' SSH server
// runs it, through cmd.exe /c, with a script longer than cmd.exe takes on a
// command line.
func TestRemoteScriptOnStandardInput(t *testing.T) {
	if len(remoteBoot) > 1000 {
		t.Fatalf("the far side's command line is %d characters", len(remoteBoot))
	}
	long := strings.Repeat("A", 9000)
	script := remoteScript("$x = '"+long+"'; \"len=$($x.Length) target=$env:WHITEHAT_TARGET é\"; [Environment]::Is64BitProcess", `C:\some env`)
	cmdexe := filepath.Join(winps.System32(), "cmd.exe")
	cmd := exec.Command(cmdexe)
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + cmdexe + `" /c ` + remoteBoot}
	cmd.Stdin = strings.NewReader(base64.StdEncoding.EncodeToString([]byte(script)))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	// The console's code page may not show é; the rest must be exact.
	if got := strings.TrimSpace(string(out)); !strings.HasPrefix(got, `len=9000 target=C:\some env `) || !strings.HasSuffix(got, "True") {
		t.Errorf("the far side said %q", got)
	}
	// A failing script fails the command, as it did on the command line.
	cmd = exec.Command(cmdexe)
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + cmdexe + `" /c ` + remoteBoot}
	cmd.Stdin = strings.NewReader(base64.StdEncoding.EncodeToString([]byte(remoteScript(`Get-Item C:\whitehat-no-such-file; 'went on'`, ""))))
	if out, err := cmd.CombinedOutput(); err == nil || strings.Contains(string(out), "went on") {
		t.Errorf("a failing script: %v %q", err, out)
	}
	// So does a script whose last statement failed without stopping it, as
	// -Command made it; a script that ends well, or says its own code, keeps it.
	for script, want := range map[string]int{
		`cmd /c exit 5`:                          1,
		`if ($true) { cmd /c exit 3 }`:           1,
		`Write-Error 'no' -ErrorAction Continue`: 1,
		`'fine'`:                                 0,
		`cmd /c exit 5; 'went on'`:               0,
		`exit 7`:                                 7,
	} {
		cmd = exec.Command(cmdexe)
		cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + cmdexe + `" /c ` + remoteBoot}
		cmd.Stdin = strings.NewReader(base64.StdEncoding.EncodeToString([]byte(remoteScript(script, ""))))
		out, _ := cmd.CombinedOutput()
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Errorf("%s: exit %d, want %d (%q)", script, got, want, out)
		}
	}
}

// With administrator rights, ssh is not given the variables that name a
// program for it to run.
func TestSSHEnvWithoutHelpers(t *testing.T) {
	env := []string{"PATH=x", "SSH_SK_HELPER=C:\\evil.exe", "ssh_askpass=y", "DISPLAY=:0", "SSH_AUTH_SOCK=z", "SSH_SK_PROVIDER=p.dll", "SSH_ASKPASS_REQUIRE=force"}
	if got := sshEnv(env, false); len(got) != len(env) {
		t.Errorf("not elevated: %q", got)
	}
	if got := strings.Join(sshEnv(env, true), " "); got != "PATH=x SSH_AUTH_SOCK=z" {
		t.Errorf("elevated: %q", got)
	}
}

// A command runs Windows' own PowerShell, and sees Windows' own folders, even
// when the environment whitehat was started with names folders of its own.
func TestWindowsFoldersFromWindows(t *testing.T) {
	fake := t.TempDir()
	for _, k := range []string{"SystemRoot", "windir", "ProgramFiles", "ProgramW6432"} {
		t.Setenv(k, fake)
	}
	out, err := Local(context.Background(), "$PSHOME; $env:SystemRoot; $env:ProgramFiles", "")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(strings.ReplaceAll(strings.TrimSpace(out), "\r", ""))
	if strings.Contains(out, fake) || len(lines) < 2 || !strings.EqualFold(lines[0], filepath.Dir(winps.PowerShell())) {
		t.Errorf("a command saw: %q", out)
	}
}

// A command's PowerShell, which may run with administrator rights, is not
// told to load a .NET profiler that the account's own environment names.
func TestNoDotNetProfiler(t *testing.T) {
	t.Setenv("COR_ENABLE_PROFILING", "1")
	t.Setenv("COR_PROFILER", "{00000000-0000-0000-0000-00000000beef}")
	t.Setenv("COR_PROFILER_PATH", filepath.Join(t.TempDir(), "p.dll"))
	t.Setenv("COMPlus_ETWEnabled", "0")
	out, err := Local(context.Background(), "'[' + $env:COR_ENABLE_PROFILING + $env:COR_PROFILER + $env:COR_PROFILER_PATH + $env:COMPlus_ETWEnabled + ']'", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out); got != "[]" {
		t.Errorf("a command saw %q", got)
	}
}

// Over SSH, the far side starts Windows PowerShell by its whole path, never a
// powershell.exe its shell might find first in the account's home folder.
func TestSSHNamesPowerShellWhole(t *testing.T) {
	// Forward slashes: a bash on the far side would drop backslashes.
	if !strings.HasPrefix(RemotePowerShell, `C:/Windows/System32/`) || strings.ContainsAny(RemotePowerShell, " '\"\\") {
		t.Fatalf("RemotePowerShell: %q", RemotePowerShell)
	}
	dir := t.TempDir()
	// A stand-in ssh that says what it was asked to run.
	standIn := filepath.Join(dir, "ssh.cmd")
	if err := os.WriteFile(standIn, []byte("@echo off\r\necho %*\r\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	was, wasElevated := sshClient, sshElevated
	defer func() { sshClient, sshElevated = was, wasElevated }()
	sshClient = func() (string, error) { return standIn, nil }
	for _, elevated := range []bool{false, true} {
		sshElevated = func() bool { return elevated }
		out, err := SSH("someone@example-host")(context.Background(), "Get-Date", "x")
		if err != nil {
			t.Fatal(err)
		}
		// The command is one argument; the stand-in shows it in quotes.
		if !strings.Contains(out, " -- someone@example-host ") || !strings.Contains(out, `"`+RemotePowerShell+" -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand ") {
			t.Errorf("ssh was asked: %q", out)
		}
		// With administrator rights, the account's ~/.ssh/config is not read.
		if none := strings.Contains(out, "-F none --"); none != elevated {
			t.Errorf("elevated %v, ssh was asked: %q", elevated, out)
		}
	}
	// The ssh program is never one found through PATH.
	if bin, err := scan.SSHClient(); err == nil && !strings.EqualFold(filepath.Dir(filepath.Dir(bin)), winps.System32()) && !strings.HasPrefix(strings.ToLower(bin), strings.ToLower(winps.ProgramFiles())+`\`) {
		t.Errorf("ssh is %s", bin)
	}
}

// The startup fix marks an entry off as Task Manager does, with the time, so
// that osquery (whitehat's inventory) reads it as off too, and an entry that
// an older whitehat marked without the time is marked again. Run against a
// scratch key under the account's own registry, removed at the end.
func TestStartupMarkReadsOff(t *testing.T) {
	ctx := context.Background()
	root := `HKEY_CURRENT_USER\Software\whitehat-test-startup-` + strconv.Itoa(os.Getpid())
	target := root + `\Microsoft\Windows\CurrentVersion\Run|Odd Entry`
	approved := `Registry::` + root + `\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
	ps := func(script string) string {
		t.Helper()
		out, err := Local(ctx, script, target)
		if err != nil {
			t.Fatal(err)
		}
		return lastLine(out)
	}
	t.Cleanup(func() {
		Local(ctx, `Remove-Item -LiteralPath 'Registry::`+root+`' -Recurse -Force -ErrorAction SilentlyContinue`, "")
	})
	ps(`New-Item -Path 'Registry::` + root + `\Microsoft\Windows\CurrentVersion\Run' -Force | Out-Null; ` +
		`Set-ItemProperty -LiteralPath 'Registry::` + root + `\Microsoft\Windows\CurrentVersion\Run' -Name 'Odd Entry' -Value 'C:\Users\Public\odd.exe'; 'made'`)
	k, _ := KindByID("startup-disable")
	// osquery's own rule (startup_items.cpp): off when the hex of the marker
	// is ^0[0-9] followed by anything but zeros only.
	osqueryOff := func() bool {
		hex := ps(`$b = (Get-ItemProperty -LiteralPath '` + approved + `' -Name 'Odd Entry').'Odd Entry'; ($b | ForEach-Object { $_.ToString('x2') }) -join ''`)
		return len(hex) == 24 && hex[0] == '0' && strings.Trim(hex[2:], "0") != ""
	}
	if got := ps(k.Check); !strings.HasPrefix(got, "bad:enabled") {
		t.Fatalf("before: %q", got)
	}
	ps(k.Fix)
	if got := ps(k.Check); got != "ok" || !osqueryOff() {
		t.Errorf("after the fix: %q, osquery reads it off: %v", got, osqueryOff())
	}
	// As whitehat before 0.3.55 marked it: off for Windows, on for osquery.
	ps(`Set-ItemProperty -LiteralPath '` + approved + `' -Name 'Odd Entry' -Type Binary -Value ([byte[]](3,0,0,0,0,0,0,0,0,0,0,0))`)
	if got := ps(k.Check); !strings.HasPrefix(got, "bad:marked as disabled without the time") || osqueryOff() {
		t.Errorf("an undated mark: %q", got)
	}
	ps(k.Fix)
	if got := ps(k.Check); got != "ok" || !osqueryOff() {
		t.Errorf("marked again: %q", got)
	}
	ps(k.Undo(""))
	if got := ps(k.Check); !strings.HasPrefix(got, "bad:enabled") || osqueryOff() {
		t.Errorf("after undo: %q", got)
	}
}

// winget is run from its folder under Program Files, never from the shortcut
// in the account's own folder or by a search of the path.
func TestWingetFromProgramFiles(t *testing.T) {
	for _, bad := range []string{"LOCALAPPDATA", "Get-Command", "where.exe"} {
		if strings.Contains(winget, bad) {
			t.Errorf("winget is found with %s", bad)
		}
	}
	// Microsoft's own package, as the Store or Windows put it there, not any
	// package that merely has its name.
	for _, want := range []string{`$_.PublisherId -eq '8wekyb3d8bbwe'`, `@('Store', 'System') -contains "$($_.SignatureKind)"`} {
		if !strings.Contains(winget, want) {
			t.Errorf("winget is taken without %s", want)
		}
	}
	out, err := Local(context.Background(), winget+"else { 'at:' + $w }", "")
	if err != nil {
		t.Fatal(err)
	}
	got := lastLine(out)
	if strings.HasPrefix(got, "skip:") {
		t.Skip("winget is not usable here: " + got)
	}
	want := strings.ToLower(winps.ProgramFiles() + `\WindowsApps\Microsoft.DesktopAppInstaller_`)
	if !strings.HasPrefix(strings.ToLower(got), "at:"+want) || !strings.HasSuffix(strings.ToLower(got), `\winget.exe`) {
		t.Errorf("winget found at %q", got)
	}
}
