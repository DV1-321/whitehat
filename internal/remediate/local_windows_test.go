package remediate

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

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
	b, err := base64.StdEncoding.DecodeString(encodeScript("Get-Date", `C:\env`))
	if err != nil || len(b)%2 != 0 {
		t.Fatal(err)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	if s := string(utf16.Decode(u)); !strings.HasPrefix(s, winps.Prefix) {
		t.Errorf("a command sent over SSH does not begin with the prefix: %.80q", s)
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

// Over SSH, the far side starts Windows PowerShell by its whole path, never a
// powershell.exe its shell might find first in the account's home folder.
func TestSSHNamesPowerShellWhole(t *testing.T) {
	if !strings.HasPrefix(RemotePowerShell, `C:\Windows\System32\`) || strings.ContainsAny(RemotePowerShell, " '\"") {
		t.Fatalf("RemotePowerShell: %q", RemotePowerShell)
	}
	dir := t.TempDir()
	// A stand-in ssh that says what it was asked to run.
	if err := os.WriteFile(filepath.Join(dir, "ssh.cmd"), []byte("@echo off\r\necho %*\r\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := SSH("someone@example-host")(context.Background(), "Get-Date", "x")
	if err != nil {
		t.Fatal(err)
	}
	// The command is one argument; the stand-in shows it in quotes.
	if !strings.Contains(out, " -- someone@example-host ") || !strings.Contains(out, `"`+RemotePowerShell+" -NoProfile -NonInteractive -EncodedCommand ") {
		t.Errorf("ssh was asked: %q", out)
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
