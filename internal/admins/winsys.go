package admins

// Windows: the group with the SID S-1-5-32-544, whatever its local name.
// This file has no build tag on purpose: the commands and the reading of
// their answers are tested on every system. Only the part that really
// starts PowerShell (admins_windows.go) is built for Windows alone.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	winGroup  = "administrators"
	adminsSID = "S-1-5-32-544"
	envName   = "WHITEHAT_ADMINS_NAME"
	envSID    = "WHITEHAT_ADMINS_SID"

	winNeedAdmin = "Changing the administrators group needs administrator rights."
)

// sidRe is the account SIDs the remove command acts on.
var sidRe = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+){1,14}$`)

// The commands. Each is a constant: no value is ever written into the text.
// The account reaches the two that change the group through an environment
// variable, and each checks it again before any cmdlet sees it.
const (
	// psMembers reads the group and changes nothing. Get-LocalGroupMember
	// fails on a group holding a SID that cannot be resolved (an account
	// deleted, or one from Microsoft Entra on some computers); the group is
	// then read through ADSI instead. Enabled comes from Get-LocalUser, for
	// the accounts of this computer only.
	psMembers = `$ErrorActionPreference = 'Stop'
$users = @{}
foreach ($u in @(Get-LocalUser)) { $users[$u.SID.Value] = $u.Enabled }
function Format-WhitehatMember ($sid, $source, $class, $name) {
 $on = ''
 if ($users.ContainsKey($sid)) { $on = $users[$sid] }
 ('member', $sid, $source, $class, $on, $name) -join '|'
}
$via = 'cmdlet'
try {
 $lines = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { Format-WhitehatMember $_.SID.Value $_.PrincipalSource $_.ObjectClass $_.Name })
} catch {
 $via = 'adsi'
 $group = (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
 $lines = @(([ADSI]('WinNT://./' + $group + ',group')).Invoke('Members') | ForEach-Object {
  $t = $_.GetType()
  $sid = (New-Object System.Security.Principal.SecurityIdentifier ($t.InvokeMember('objectSid', 'GetProperty', $null, $_, $null), 0)).Value
  $class = $t.InvokeMember('Class', 'GetProperty', $null, $_, $null)
  $name = $t.InvokeMember('Name', 'GetProperty', $null, $_, $null)
  $source = 'Unknown'
  if ($users.ContainsKey($sid)) { $source = 'Local' }
  Format-WhitehatMember $sid $source $class $name
 })
}
$lines
('via', $via) -join '|'
'done'`

	// psRemove takes one member out by its SID, the one psMembers read. A
	// SID that nothing resolves any more cannot be named to the cmdlet, so
	// ADSI is tried when the cmdlet fails.
	psRemove = `$ErrorActionPreference = 'Stop'
$sid = $env:WHITEHAT_ADMINS_SID
if ($sid -cnotmatch '^S-1-[0-9]+(-[0-9]+){1,14}\z' -or $sid -ceq 'S-1-5-32-544') { throw 'refused: not the SID of an account' }
try { Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $sid } catch {
 if ($_.FullyQualifiedErrorId -notlike 'MemberNotFound*') {
  $first = $_
  try {
   $group = (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
   ([ADSI]('WinNT://./' + $group + ',group')).Remove('WinNT://' + $sid)
  } catch { throw ('Remove-LocalGroupMember said: ' + $first + ' Through ADSI: ' + $_) }
 }
}
'done'`

	// psAdd puts one account in the group by its name, which Windows looks
	// up the usual way: an account of this computer first.
	psAdd = `$ErrorActionPreference = 'Stop'
$name = $env:WHITEHAT_ADMINS_NAME
if ($name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z') { throw 'refused: not an account name' }
try { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $name } catch { if ($_.FullyQualifiedErrorId -notlike 'MemberExists*') { throw } }
'done'`
)

// winScripts is every Windows command; the tests read it.
var winScripts = map[string]string{"members": psMembers, "remove": psRemove, "add": psAdd}

// parseWinMembers reads psMembers' answer.
func parseWinMembers(out string) ([]entry, error) {
	var es []entry
	done := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		kind, rest, _ := strings.Cut(line, "|")
		switch {
		case kind == "member":
			p := strings.SplitN(rest, "|", 5)
			if len(p) != 5 || !sidRe.MatchString(p[0]) {
				return nil, fmt.Errorf("the answer about the administrators group could not be read: %q", line)
			}
			name := p[4]
			if i := strings.LastIndex(name, `\`); i >= 0 {
				name = name[i+1:]
			}
			es = append(es, entry{
				Member: Member{
					Name:    name,
					Group:   winGroup,
					Enabled: p[3] != "False",
					Builtin: strings.HasSuffix(p[0], "-500"),
					Local:   p[1] == "Local" || p[1] == "MicrosoftAccount",
				},
				id: p[0],
			})
		case strings.TrimSpace(line) == "done":
			done = true
		}
	}
	if !done {
		return nil, errors.New("the answer about the administrators group was cut short")
	}
	return es, nil
}

// psFunc runs one of the fixed commands with Windows' own PowerShell, with
// the values in the environment. The real one is ps (admins_windows.go).
type psFunc func(ctx context.Context, command string, env ...string) (string, error)

type winSys struct{ ps psFunc }

func (w winSys) members(ctx context.Context) ([]entry, error) {
	out, err := w.ps(ctx, psMembers)
	if err != nil {
		return nil, err
	}
	return parseWinMembers(out)
}

// ready: whether this runs with administrator rights is left to Windows,
// which refuses the command otherwise.
func (winSys) ready() error { return nil }

// same: Windows account names do not depend on case.
func (winSys) same(a, b string) bool { return strings.EqualFold(a, b) }

func (w winSys) remove(ctx context.Context, group string, e entry) error {
	if group != winGroup || !sidRe.MatchString(e.id) || e.id == adminsSID {
		return errors.New("refused: not a member of the administrators group, by its SID")
	}
	if _, err := w.ps(ctx, psRemove, envSID+"="+e.id); err != nil {
		return fmt.Errorf("%w. %s", err, winNeedAdmin)
	}
	return nil
}

func (w winSys) add(ctx context.Context, group, name string) error {
	if group != winGroup || !NameRe.MatchString(name) {
		return errors.New("refused: not an account name for the administrators group")
	}
	if _, err := w.ps(ctx, psAdd, envName+"="+name); err != nil {
		return fmt.Errorf("%w. %s", err, winNeedAdmin)
	}
	return nil
}
