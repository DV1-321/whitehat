package recheck

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"whitehat/internal/remediate"
)

// Another host of the charter is read again the way its owner reads it by
// hand: over their own SSH access, with the whitehat installed there doing
// the same read-only collection. whitehat on this computer holds no
// credential for it; "whitehat recheck -host <name>" is a command a person
// runs, and the ssh program it starts uses their keys.
//
// The inventory comes back as base64 text between two marker lines, so that
// no shell and no code page on the way can change a byte of it.

// RemoteLimit is how long the collection on the other host may take.
const RemoteLimit = 15 * time.Minute

const marker = "whitehat-remote: "

// RemoteScript runs on the other host, a Windows computer, in PowerShell. The
// host's name in the charter arrives in $env:WHITEHAT_TARGET. It changes
// nothing there and writes no file. whitehat.exe is looked for under Program
// Files as that computer's registry names it: the session's environment is
// the account's own, which any program running as it can set.
const RemoteScript = `$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent(); ` +
	`if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { '` + marker + `not-elevated'; exit 0 } ` +
	`if ($env:WHITEHAT_TARGET -notmatch '^[a-z0-9][a-z0-9._-]{0,62}$') { '` + marker + `bad-name'; exit 0 } ` +
	`$cv = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion'; $pf = [Microsoft.Win32.Registry]::GetValue($cv, 'ProgramW6432Dir', $null); if (-not $pf) { $pf = [Microsoft.Win32.Registry]::GetValue($cv, 'ProgramFilesDir', $null) }; ` +
	`if (-not $pf) { '` + marker + `not-installed'; exit 0 } ` +
	`$wh = Join-Path $pf 'whitehat\whitehat.exe'; ` +
	`if (-not (Test-Path -LiteralPath $wh)) { '` + marker + `not-installed'; exit 0 } ` +
	`$i = New-Object Diagnostics.ProcessStartInfo; $i.FileName = $wh; ` +
	`$i.Arguments = 'collect -host ' + $env:WHITEHAT_TARGET + ' -o -'; ` +
	`$i.UseShellExecute = $false; $i.CreateNoWindow = $true; $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true; ` +
	`$i.StandardOutputEncoding = [Text.Encoding]::UTF8; ` +
	`$c = [Diagnostics.Process]::Start($i); $e = $c.StandardError.ReadToEndAsync(); $o = $c.StandardOutput.ReadToEnd(); $c.WaitForExit(); ` +
	`if ($c.ExitCode -ne 0) { '` + marker + `failed'; $e.Result; exit 0 } ` +
	`'` + marker + `begin'; [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($o)); '` + marker + `end'`

// Inventory takes the other host's answer apart and returns the inventory it
// sent, as the bytes whitehat wrote there. host is only used in the words of
// an error.
func Inventory(host, answer string) ([]byte, error) {
	lines := strings.Split(strings.ReplaceAll(answer, "\r\n", "\n"), "\n")
	begin, end := -1, -1
	for i, l := range lines {
		switch what, ok := strings.CutPrefix(strings.TrimSpace(l), marker); {
		case !ok:
		case what == "not-elevated":
			return nil, fmt.Errorf("the SSH sign-in on %s has no administrator rights there. Without them several checks cannot look, and a finding could seem gone when it is not. Collect on %s itself from a window opened as administrator", host, host)
		case what == "not-installed":
			return nil, fmt.Errorf("whitehat is not installed on %s (no whitehat.exe in its Program Files\\whitehat folder)", host)
		case what == "bad-name":
			return nil, fmt.Errorf("%q is not a host name of the charter's form", host)
		case what == "failed":
			return nil, fmt.Errorf("the collection on %s did not finish: %s", host, short(strings.Join(lines[i+1:], " ")))
		case what == "begin" && begin < 0:
			begin = i
		case what == "end" && begin >= 0 && end < 0:
			end = i
		}
	}
	if begin < 0 || end < 0 {
		return nil, fmt.Errorf("%s did not send an inventory. It answered: %s", host, short(answer))
	}
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(strings.Join(lines[begin+1:end], "")), ""))
	if err != nil || len(b) == 0 {
		return nil, fmt.Errorf("the inventory %s sent arrived damaged", host)
	}
	return b, nil
}

// short is the other host's words as they may be shown: without the escape
// codes and control characters a terminal would act on, on one line, and no
// longer than a few lines.
func short(s string) string {
	s = strings.Join(strings.Fields(remediate.PlainText(s)), " ")
	if s == "" {
		return "nothing"
	}
	if r := []rune(s); len(r) > 400 {
		return string(r[:400]) + "..."
	}
	return s
}
