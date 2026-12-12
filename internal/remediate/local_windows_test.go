package remediate

import (
	"context"
	"encoding/base64"
	"os"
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
	pf := os.Getenv("ProgramW6432")
	if pf == "" {
		pf = os.Getenv("ProgramFiles")
	}
	want := strings.ToLower(pf + `\WindowsApps\Microsoft.DesktopAppInstaller_`)
	if !strings.HasPrefix(strings.ToLower(got), "at:"+want) || !strings.HasSuffix(strings.ToLower(got), `\winget.exe`) {
		t.Errorf("winget found at %q", got)
	}
}
