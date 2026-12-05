package decoy

import (
	"fmt"
	"strings"
)

// The commands below are the whole of what "decoy account", "decoy audit" and
// "decoy remove" run on Windows. They are fixed text. The one value each
// takes (an account name from AccountNames, or a recorded file path) is read
// by the command from the environment variable WHITEHAT_TARGET; it is never
// made part of the command text, so no name or path can add a command.
//
// None of this has a test that runs it: a test must not create an account or
// change the audit setting of the computer it runs on. The tests replace
// System instead. See docs/HARDENING.md for what to check on a real computer.

// fileSystemAudit is the audit subcategory "File System" under Object Access.
// The GUID is the same on every Windows; the name is translated.
const fileSystemAudit = "{0CCE921D-69AE-11D9-BED3-505054503030}"

const (
	// psGroups counts the local groups an account is a direct member of.
	psGroups = `$a = [ADSI]('WinNT://' + $env:COMPUTERNAME + '/' + $n + ',user'); $gs = @($a.psbase.Invoke('Groups')); `

	// psAccountState prints "absent", or "present|<enabled>|<number of groups>".
	psAccountState = `$n = $env:WHITEHAT_TARGET; $u = Get-LocalUser -Name $n -ErrorAction SilentlyContinue; ` +
		`if (-not $u) { 'absent'; exit 0 }; ` + psGroups + `'present|' + $u.Enabled + '|' + $gs.Count`

	// psCreateAccount creates the account disabled. The password is 32 random
	// bytes made here, handed to Windows once, and gone when this command
	// ends; it is not printed and nothing else ever holds it. The four fixed
	// characters at its end only satisfy a password policy that wants every
	// kind of character. New-LocalUser puts the account in no group; whatever
	// group it is found in afterwards, it is taken out of.
	psCreateAccount = `$n = $env:WHITEHAT_TARGET; ` +
		`if (Get-LocalUser -Name $n -ErrorAction SilentlyContinue) { throw 'an account of that name already exists' }; ` +
		`$b = New-Object byte[] 32; $r = [Security.Cryptography.RandomNumberGenerator]::Create(); $r.GetBytes($b); $r.Dispose(); ` +
		`$p = ConvertTo-SecureString ([Convert]::ToBase64String($b) + 'aA1!') -AsPlainText -Force; [Array]::Clear($b, 0, 32); ` +
		`New-LocalUser -Name $n -Password $p -Disabled -PasswordNeverExpires -UserMayNotChangePassword | Out-Null; ` +
		psGroups +
		`foreach ($g in $gs) { $gn = $g.GetType().InvokeMember('Name', 'GetProperty', $null, $g, $null); Remove-LocalGroupMember -Group $gn -Member $n }`

	// psDeleteAccount deletes the account, and refuses one that is enabled.
	psDeleteAccount = `$n = $env:WHITEHAT_TARGET; $u = Get-LocalUser -Name $n; ` +
		`if ($u.Enabled) { throw 'the account is enabled; whitehat deletes only the disabled account it created' }; Remove-LocalUser -Name $n`

	// psRule is the audit entry: Everyone (S-1-1-0), ReadData, Success. Only
	// the audit part of the file's security settings is fetched and written
	// back; its owner and its permissions are not touched, and its content is
	// not read.
	psRule = `$p = $env:WHITEHAT_TARGET; $acl = [IO.File]::GetAccessControl($p, [Security.AccessControl.AccessControlSections]::Audit); ` +
		`$rule = New-Object Security.AccessControl.FileSystemAuditRule((New-Object Security.Principal.SecurityIdentifier('S-1-1-0')), ` +
		`[Security.AccessControl.FileSystemRights]::ReadData, [Security.AccessControl.AuditFlags]::Success); `
	psAuditFile   = psRule + `$acl.AddAuditRule($rule); [IO.File]::SetAccessControl($p, $acl)`
	psUnauditFile = psRule + `[void]$acl.RemoveAuditRuleSpecific($rule); [IO.File]::SetAccessControl($p, $acl)`
)

// auditpolGet and auditpolSet are the arguments given to Windows' own
// auditpol.exe. /success changes only whether successes are audited; whether
// failures are is left as it was.
var auditpolGet = []string{"/get", "/subcategory:" + fileSystemAudit, "/r"}

func auditpolSet(on bool) []string {
	word := "disable"
	if on {
		word = "enable"
	}
	return []string{"/set", "/subcategory:" + fileSystemAudit, "/success:" + word}
}

// parseAuditpol reads the answer of "auditpol /get /r": a header line and one
// line of comma-separated values, the setting in the field after the GUID.
// Windows writes the setting as words, in the language of the computer. Only
// the four English answers are understood; any other is an error, and nothing
// is changed, because guessing wrong here would later switch off auditing the
// owner had on.
func parseAuditpol(out string) (on bool, err error) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(line), ",")
		for i := range f {
			if !strings.EqualFold(strings.TrimSpace(f[i]), fileSystemAudit) || i+1 >= len(f) {
				continue
			}
			switch strings.TrimSpace(f[i+1]) {
			case "Success", "Success and Failure":
				return true, nil
			case "No Auditing", "Failure":
				return false, nil
			}
			return false, fmt.Errorf("the audit setting was not understood (this Windows may not be in English); nothing was changed")
		}
	}
	return false, fmt.Errorf("auditpol did not report the File System audit setting; nothing was changed")
}

// parseAccountState reads what psAccountState printed.
func parseAccountState(out string) (exists, enabled bool, groups int, err error) {
	out = strings.TrimSpace(out)
	if out == "absent" {
		return false, false, 0, nil
	}
	var word string
	f := strings.Split(out, "|")
	if len(f) == 3 && f[0] == "present" {
		word = f[1]
		if _, err := fmt.Sscanf(f[2], "%d", &groups); err == nil && (word == "True" || word == "False") {
			return true, word == "True", groups, nil
		}
	}
	return false, false, 0, fmt.Errorf("the account could not be looked at (unexpected answer from Windows)")
}
