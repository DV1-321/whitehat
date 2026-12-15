package decoy

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// The decoy list of another Windows host of the charter can be looked over
// from the page of this one, over the person's own SSH access. Two fixed
// scripts do it:
//   - RemoteShow reads the list there and sends its bytes back. It changes
//     nothing. The page shows the person what the list holds, with the SHA-256
//     of exactly those bytes;
//   - RemoteKeep has the whitehat installed there keep the list ("whitehat
//     decoy review -sha"), which it does only while the list is still exactly
//     what the person was shown.
//
// So what is kept is what a person saw, and the keeping is done by the other
// host's own whitehat, with the checks it makes on its own computer.

const remoteMark = "whitehat-decoys: "

// RemoteShow runs on the other host in PowerShell. It reads only.
const RemoteShow = `$l = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'whitehat\` + ListName + `'; ` +
	`if (-not (Test-Path -LiteralPath $l -PathType Leaf)) { '` + remoteMark + `none'; exit 0 } ` +
	`if ((Get-Item -LiteralPath $l).Length -gt 1048576) { '` + remoteMark + `too-big'; exit 0 } ` +
	`'` + remoteMark + `begin'; [Convert]::ToBase64String([IO.File]::ReadAllBytes($l)); '` + remoteMark + `end'`

// RemoteKeep runs on the other host in PowerShell, with the SHA-256 the
// person approved in $env:WHITEHAT_TARGET. whitehat.exe is looked for under
// Program Files as that computer's registry names it, as the collection over
// SSH does (internal/recheck).
const RemoteKeep = `$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent(); ` +
	`if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { '` + remoteMark + `not-elevated'; exit 0 } ` +
	`if ($env:WHITEHAT_TARGET -notmatch '^[0-9a-f]{64}$') { '` + remoteMark + `bad-sum'; exit 0 } ` +
	`$cv = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion'; $pf = [Microsoft.Win32.Registry]::GetValue($cv, 'ProgramW6432Dir', $null); if (-not $pf) { $pf = [Microsoft.Win32.Registry]::GetValue($cv, 'ProgramFilesDir', $null) }; ` +
	`if (-not $pf) { '` + remoteMark + `not-installed'; exit 0 } ` +
	`$wh = Join-Path $pf 'whitehat\whitehat.exe'; ` +
	`if (-not (Test-Path -LiteralPath $wh)) { '` + remoteMark + `not-installed'; exit 0 } ` +
	`$i = New-Object Diagnostics.ProcessStartInfo; $i.FileName = $wh; ` +
	`$i.Arguments = 'decoy review -sha ' + $env:WHITEHAT_TARGET; ` +
	`$i.UseShellExecute = $false; $i.CreateNoWindow = $true; $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true; ` +
	`$c = [Diagnostics.Process]::Start($i); $e = $c.StandardError.ReadToEndAsync(); $o = $c.StandardOutput.ReadToEnd(); $c.WaitForExit(); ` +
	`if ($c.ExitCode -ne 0) { '` + remoteMark + `failed'; $e.Result; exit 0 } ` +
	`'` + remoteMark + `kept'`

// RemoteShown takes the answer to RemoteShow apart: the records of the other
// host's list and the SHA-256 of the bytes they came from, as Shown gives
// them for this computer's list. sum is "" when there is no list there.
func RemoteShown(host, answer string) (recs []Record, sum string, err error) {
	lines := strings.Split(strings.ReplaceAll(answer, "\r\n", "\n"), "\n")
	begin, end := -1, -1
	for i, l := range lines {
		switch what, ok := strings.CutPrefix(strings.TrimSpace(l), remoteMark); {
		case !ok:
		case what == "none":
			return nil, "", nil
		case what == "too-big":
			return nil, "", fmt.Errorf("the decoy list on %s is larger than any list whitehat writes; it was not read", host)
		case what == "begin" && begin < 0:
			begin = i
		case what == "end" && begin >= 0 && end < 0:
			end = i
		}
	}
	if begin < 0 || end < 0 {
		return nil, "", fmt.Errorf("%s did not send its decoy list. It answered: %s", host, brief(answer))
	}
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(strings.Join(lines[begin+1:end], "")), ""))
	if err != nil {
		return nil, "", fmt.Errorf("the decoy list %s sent arrived damaged", host)
	}
	recs, err = parse("the decoy list of "+host, b)
	if err != nil {
		return nil, "", err
	}
	h := sha256.Sum256(b)
	return recs, hex.EncodeToString(h[:]), nil
}

// RemoteKept reads the answer to RemoteKeep: nil when the other host's
// whitehat kept the list.
func RemoteKept(host, answer string) error {
	lines := strings.Split(strings.ReplaceAll(answer, "\r\n", "\n"), "\n")
	for i, l := range lines {
		switch what, ok := strings.CutPrefix(strings.TrimSpace(l), remoteMark); {
		case !ok:
		case what == "kept":
			return nil
		case what == "not-elevated":
			return fmt.Errorf("the SSH sign-in on %s has no administrator rights there, and the list is kept where only administrators can change it. Nothing was changed", host)
		case what == "not-installed":
			return fmt.Errorf("whitehat is not installed on %s (no whitehat.exe in its Program Files\\whitehat folder). Nothing was changed", host)
		case what == "bad-sum":
			return fmt.Errorf("what was sent to %s is not the SHA-256 of a list. Nothing was changed", host)
		case what == "failed":
			said := brief(strings.Join(lines[i+1:], " "))
			if strings.Contains(said, "flag provided but not defined") {
				return fmt.Errorf("the whitehat installed on %s is older than this one and cannot keep its list from here. Install the newest whitehat there, then press Fix this again. Nothing was changed", host)
			}
			return fmt.Errorf("%s did not keep the list: %s", host, said)
		}
	}
	return fmt.Errorf("%s did not say whether it kept the list. It answered: %s", host, brief(answer))
}

func brief(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return "nothing"
	}
	if r := []rune(s); len(r) > 400 {
		return string(r[:400]) + "..."
	}
	return s
}
