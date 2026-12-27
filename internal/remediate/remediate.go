// Package remediate holds the settings whitehat can put right itself: a short,
// fixed list of baseline protections that public guidance agrees on (the CIS
// Critical Security Controls, which SANS teaches and which were once the
// "SANS Top 20", and matching CISA and Microsoft advice).
//
// It is deliberately narrow:
//   - every control is compiled in below: one read-only check and one fix,
//     both fixed commands. Nothing from a host, a feed or a model chooses or
//     shapes a command;
//   - a fix only switches a protection back on or a legacy risk off. No
//     control deletes files, removes software, kills processes, changes
//     passwords or touches firewall rules;
//   - it acts on the computer it runs on, with the rights of the person (or
//     scheduled task) that started it. Only when the charter says
//     remote_fixes: ssh may a person also send a fix to another host, over
//     that person's own SSH access (see ssh.go). whitehat stores no
//     credentials either way;
//   - the charter's auto_actions rule decides how far it may go: none (report
//     only), approve (fix when a person asks) or safe (whitehat also puts the
//     controls marked Safe right alone, see alone.go);
//   - every change is written to a log, and each fix is checked afterwards.
package remediate

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"whitehat/internal/feeds"
	"whitehat/internal/wording"
)

// Control is one protection whitehat knows how to check and restore.
type Control struct {
	ID    string
	Title string
	Why   string // what an attacker gains while it is wrong
	Ref   string // where public guidance asks for it
	Check string // prints ok, bad:<detail> or skip:<reason>; changes nothing
	Fix   string
	Undo  string // empty: whitehat will not switch this protection off again
	// UndoWas: Undo is given, as WHITEHAT_TARGET, what the check said before
	// the fix (the log keeps it), so that it puts back only what was so.
	UndoWas bool
	// Parts are the names in the check's answer that can each be wrong and be
	// taken back by themselves, and FixPart puts right only those it is given
	// as WHITEHAT_TARGET: when the owner took one back and another goes wrong
	// later, that one is still repaired.
	Parts   []string
	FixPart string
	// Does says in words what the fix does, for the person who agrees to it.
	// Empty: the title says it (see DoesText). The command itself is shown
	// only when asked for (whitehat fix -commands).
	Does string
	// Reboot: the fix takes effect after a restart.
	Reboot bool
	// Manual: never applied unattended or as part of "fix everything"; a
	// person must name it, because it can lock someone out.
	Manual bool
	// Press: only a person's press sets it. No rule of the charter lets
	// whitehat do it alone, finding_fixes: alone included (fix.Batch.Alone).
	Press bool
	// NeedsTarget: works on the environment folder, so needs -env.
	NeedsTarget bool
	// Safe: whitehat may put this right alone when the charter says
	// auto_actions: safe. Only a control whose fix switches a protection back
	// on is marked: it disables nothing, removes nothing, fetches nothing, and
	// the owner can switch the protection off again.
	Safe bool
	// Also: not on that list, but the owner may add it, one control at a
	// time, by naming it in the charter's auto_actions_also. These go a step
	// further than switching a protection back on: one fetches signatures
	// from Microsoft, seven have an updater install updates (Windows Update,
	// winget, Chocolatey, Tailscale's and Docker Desktop's own, the Linux
	// package manager, and, as the person, scoop and npm), two switch off
	// something old that a household might, rarely, still use.
	// Each can be reversed or is harmless to repeat, except an installed
	// update, which only a person can remove.
	// Nothing else in the catalogue can be added: charter.AlsoAllowed is the
	// same list, and a test holds them together.
	Also bool
	// Minutes is how long the fix may take when it needs more than the three
	// minutes every command gets.
	Minutes int
	// Repeats: the fix is needed again whenever its maker publishes
	// something new, so fixing it twice in a day says nothing about
	// somebody switching it off.
	Repeats bool
	// OS is the operating system the control is for: empty for Windows, or
	// "linux". A control is checked and fixed only by a whitehat that runs on
	// that system, on the computer it runs on; it is never sent to another.
	OS string
	// Every: alone, the fix is not tried again within this time of the last
	// try, whatever came of it.
	Every time.Duration
	// Partial: the fix may leave some of it undone for a reason only a person
	// can settle (a program that is open, a package held back). When the
	// number the check gives went down, that is "fixed"; when it did not,
	// it is "stuck", which is said and logged and is no failure.
	Partial bool
	// RestSkip: the check may answer "skip" for the part of it that whitehat
	// cannot change (a policy of an organization sets it). When the check was
	// "bad" before the fix and says that afterwards, the fix did what it
	// could: "fixed", with what is left and why.
	RestSkip bool
	// You: the updater lives in the account's own folder, which any program
	// running as that account can change. whitehat runs it only as that
	// account, without administrator rights: by the task "whitehat updates
	// as you" (UserTaskName, "remediate -user"), or when a person starts it
	// from an ordinary window, not one opened as administrator. Its commands refuse administrator
	// rights themselves, and a run with them (the hourly task, an elevated
	// prompt) leaves it out (Options.User).
	You bool
}

// here reports whether the control is for the system this whitehat runs on.
func (c Control) here() bool {
	if c.OS == "" {
		return thisOS == "windows"
	}
	return c.OS == thisOS
}

// leftAlone counts the programs a fix says it left alone on purpose: the
// names before its reason in brackets, separated by commas or semicolons.
func leftAlone(left string) int {
	names, _, _ := strings.Cut(left, " (")
	if strings.TrimSpace(names) == "" {
		return 0
	}
	return strings.Count(names, ", ") + strings.Count(names, "; ") + 1
}

// openNow is what an updater's fix said, on a line of its own ("open:"),
// about the programs it could not update that are open now: their names,
// five at most. The line may stand anywhere in the answer; the last line
// stays free for "left:", "stuck:" and "down:".
func openNow(said string) []string {
	var names []string
	for _, l := range strings.Split(said, "\n") {
		list, ok := strings.CutPrefix(strings.TrimSpace(l), "open:")
		if !ok {
			continue
		}
		names = nil
		for _, n := range strings.Split(list, ";") {
			if n = oneLine(n); n != "" && len(n) <= 80 && len(names) < 5 {
				names = append(names, n)
			}
		}
	}
	return names
}

// openWords says which programs are open and what to do about it: "Windows
// Terminal is open: close it and press Fix again". After a run nobody asked
// for there is no button to press: whitehat tries again by itself.
func openWords(names []string, alone bool) string {
	list, is, it := names[0], " is open: close ", "it"
	if n := len(names); n > 1 {
		list, is, it = strings.Join(names[:n-1], ", ")+" and "+names[n-1], " are open: close ", "them"
	}
	if alone {
		return list + is + it + ", and whitehat updates " + it + " at its next try"
	}
	return list + is + it + " and press Fix again"
}

// count is the number a check's answer begins with, or -1.
func count(detail string) int {
	n, i := 0, 0
	for i < len(detail) && detail[i] >= '0' && detail[i] <= '9' && i < 6 {
		n = n*10 + int(detail[i]-'0')
		i++
	}
	if i == 0 {
		return -1
	}
	return n
}

// wuWanted picks, from what a Windows Update search found, the updates of
// the classes Security Updates and Critical Updates, by the fixed identifiers
// Microsoft gives those classes. Drivers, feature updates, previews and
// Defender signatures are not among them.
const wuWanted = `$want = '0fa1201d-4330-4fa8-8ae9-b877473b6441', 'e6cf1350-c01b-414d-a61f-263d14d133b4'; ` +
	`$found = @($q.Search("IsInstalled=0 and IsHidden=0 and Type='Software'").Updates | Where-Object { $u = $_; @($u.Categories | Where-Object { $want -contains $_.CategoryID }).Count -gt 0 }); `

type minutesKey struct{}

// limit is how long one command may run: three minutes, or what Apply set
// for a fix that needs longer.
func limit(ctx context.Context) time.Duration {
	if d, ok := ctx.Value(shortKey{}).(time.Duration); ok && d > 0 {
		return d
	}
	if m, ok := ctx.Value(minutesKey{}).(int); ok && m > 3 {
		return time.Duration(m) * time.Minute
	}
	return 3 * time.Minute
}

// shortKey carries a shorter limit than any command has; only the tests set
// it, to see a command run into its limit without waiting three minutes.
type shortKey struct{}

// TooLongError is a command that was stopped because it ran into its time
// limit. Its text is for the person: the stopped program itself says nothing,
// and "exit status 1" tells nobody what happened.
type TooLongError struct {
	Away bool          // the command ran on another computer, over SSH
	Most time.Duration // the limit it ran into
}

func (e *TooLongError) Error() string {
	who := "it"
	if e.Away {
		who = "the other computer"
	}
	return fmt.Sprintf("%s did not answer within %s, so whitehat stopped waiting", who, span(e.Most))
}

// Is lets errors.Is(err, context.DeadlineExceeded) find it.
func (e *TooLongError) Is(target error) bool { return target == context.DeadlineExceeded }

// span is a time limit in words: "3 minutes", "1 minute", "40 seconds".
func span(d time.Duration) string {
	n, unit := int((d+time.Minute/2)/time.Minute), "minute"
	if d < time.Minute {
		n, unit = int((d+time.Second/2)/time.Second), "second"
		if n < 1 {
			n = 1
		}
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// ranOut reports whether a command ended because its own limit (ctx, made
// from parent) was reached, and not because whoever started it gave up.
func ranOut(ctx, parent context.Context) bool {
	return ctx.Err() == context.DeadlineExceeded && parent.Err() == nil
}

const uacKey = `'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'`
const guest = `Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' }`
const defender = `$s = Get-MpComputerStatus -ErrorAction Stop; if (-not $s.AntivirusEnabled -or ($s.AMRunningMode -and $s.AMRunningMode -ne 'Normal')) { 'skip:Microsoft Defender is not the active antivirus on this computer' } `

// cfaPolicy skips Controlled folder access where a policy sets it: a value
// set with Set-MpPreference would not take.
const cfaPolicy = `elseif ($null -ne (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access' -Name EnableControlledFolderAccess -ErrorAction SilentlyContinue)) { 'skip:a policy of your organization sets Controlled folder access on this computer' } `

// winget is how the two commands below find Windows' own package manager: in
// the folder Windows installed it to (App Installer, under Program
// Files\WindowsApps), as Windows' own list of the account's apps names it, and
// only while that folder and the program can be changed by the system alone.
// The shortcut of the same name in the account's folder
// (AppData\Local\Microsoft\WindowsApps) is not used, and the path is never
// searched: any program running as the account can put something there, and
// the hourly task would run it with administrator rights.
//
// The package must be Microsoft's (publisher 8wekyb3d8bbwe) as the Store or
// Windows itself put it there. Any account may install a package of its own
// that is signed and merely named Microsoft.DesktopAppInstaller; Windows puts
// that under WindowsApps too, in a folder only the system can change, so the
// folder alone does not tell them apart.
const winget = `$w = $null; $wr = [Environment]::GetFolderPath('ProgramFiles') + '\WindowsApps\'; ` +
	`foreach ($p in @(Get-AppxPackage -Name Microsoft.DesktopAppInstaller -ErrorAction SilentlyContinue | Where-Object { $_.PublisherId -eq '8wekyb3d8bbwe' -and @('Store', 'System') -contains "$($_.SignatureKind)" -and "$($_.InstallLocation)".StartsWith($wr, [StringComparison]::OrdinalIgnoreCase) } | Sort-Object { [version]$_.Version } -Descending)) { ` +
	`$x = Join-Path $p.InstallLocation 'winget.exe'; if (Test-Path -LiteralPath $x -PathType Leaf) { $w = $x; break } }; ` +
	`$wok = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'); $ww = @(); $sid = [Security.Principal.SecurityIdentifier]; ` +
	`if ($w) { foreach ($q in @((Split-Path -Parent $w), $w)) { try { $acl = Get-Acl -LiteralPath $q; if ($wok -notcontains $acl.GetOwner($sid).Value) { $ww += $q }; ` +
	`if (@($acl.GetAccessRules($true, $true, $sid) | Where-Object { $_.AccessControlType -eq 'Allow' -and ([int]$_.FileSystemRights -band 0x500D0046) -and -not ([int]$_.PropagationFlags -band 2) -and ($wok -notcontains $_.IdentityReference.Value) }).Count) { $ww += $q } } catch { $ww += $q } } }; ` +
	`if (-not $w) { 'skip:winget, the package manager of Windows, is not installed for the account whitehat runs as' } ` +
	`elseif ($ww.Count) { 'skip:the folder winget is in can be changed by others than the system (' + (@($ww | Select-Object -Unique) -join ', ') + '), so whitehat does not run it' } `

// wingetRows runs winget's own listing of programs that have an update in
// its community source and keeps the rows of the first table, the lines after
// the rule of dashes, as $pk: each with its name (n) and winget's identifier
// (i). A row is read from the right: the version available, the version
// installed (which may be written "< 1.2"), then the identifier; the rest is
// the name. Columns are not split on runs of spaces, because winget leaves
// only one space after a column that is full ("Android SDK Platform-Tools
// Google.PlatformTools 37.0.3"). A row whose identifier does not look like one
// keeps an empty i: it is counted, and never passed to winget. The table ends
// at the first line whose last word is not a version; some makers write a
// version as "v1.3.0", and that is one too. winget ends with 0 when
// nothing is newer, so a listing that failed (no table, another ending) is
// said to have failed and is not read as "everything is up to date".
const wingetRows = `else { $pk = @(); $in = $false; $wo = @(& $w upgrade --source winget --disable-interactivity --accept-source-agreements 2>$null); $wx = $LASTEXITCODE; $global:LASTEXITCODE = 0; foreach ($l in $wo) { ` +
	`if (-not $in) { if ($l -match '^-{10,}') { $in = $true }; continue }; ` +
	`$t = @("$l".Trim() -split '\s+'); if ($t.Count -ge 2 -and $t[-1] -eq 'winget') { $t = @($t[0..($t.Count - 2)]) }; ` +
	`if ($t.Count -lt 4 -or $t[-1] -notmatch '^v?\d') { break }; $k = $t.Count - 3; if ($t[$k] -match '^[<>]=?$') { $k-- }; ` +
	`if ($k -lt 1) { break }; $i = $t[$k]; if ($i -notmatch '^[A-Za-z0-9][A-Za-z0-9.+_-]{1,120}$' -or $i -notmatch '\.') { $i = '' }; ` +
	`$pk += [pscustomobject]@{ n = ($t[0..($k - 1)] -join ' '); i = $i } }; ` +
	`if (-not $in -and $wx) { throw ('winget could not list the updates (it ended with ' + $wx + '); is this computer online? Nothing was changed') }; `

// wingetOpen runs after the updates, with $tried the rows the fix handed to
// winget. It asks winget once more what still has a newer version, and for
// each tried program that is still listed (ten at most) looks whether it is
// open now; those it names on a line "open:", which Apply turns into "close
// it and press Fix again". An open program is the common reason winget
// installs nothing, and winget does not say so.
//
// Everything here only reads. A program counts as open when a process in a
// person's session (not session 0, where services run: closing is no remedy
// for those) runs from the folder the program is installed in. That folder
// is the app package's, for a program Windows keeps as one (the package is
// found by winget's identifier, which for those is the package's name), or
// else the install folder Windows' list of installed programs gives for an
// entry of the same name. winget cuts a long name short with a sign that is
// no plain letter; then the entry's name need only begin with what is left.
// A folder that many programs share (Program Files itself, the Windows
// folder, a drive) is never used: everything running would count. When
// anything fails, or nothing can be told, no line is written, and the
// general sentence stands. The name is winget's own text, so only letters,
// digits and a few signs of it are kept.
const (
	wingetAgain = `@(& $w upgrade --source winget --accept-source-agreements --disable-interactivity 2>$null)`
	openRun     = `@(Get-CimInstance -ClassName Win32_Process -OperationTimeoutSec 30 -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -ne 0 -and $_.ExecutablePath } | ForEach-Object { "$($_.ExecutablePath)" })`
	openUn      = `@(Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.InstallLocation })`
	wingetOpen  = `$open = @(); if ($tried.Count) { try { ` + isAdmin +
		`$w2 = @(` + wingetAgain + ` | ForEach-Object { ' ' + ("$_".Trim() -replace '\s+', ' ') + ' ' }); ` +
		`$still = @($tried | Where-Object { $i = ' ' + $_.i + ' '; @($w2 | Where-Object { $_.Contains($i) }).Count } | Select-Object -First 10); ` +
		`if ($still.Count) { $oc = [StringComparison]::OrdinalIgnoreCase; $run = ` + openRun + `; $un = ` + openUn + `; ` +
		`$no = @('ProgramFiles', 'ProgramFilesX86', 'CommonProgramFiles', 'CommonProgramFilesX86', 'CommonApplicationData', 'UserProfile', 'LocalApplicationData', 'ApplicationData' | ForEach-Object { [Environment]::GetFolderPath($_) } | Where-Object { $_ }); ` +
		`$win = [Environment]::GetFolderPath('Windows') + '\'; ` +
		`foreach ($r in $still) { $dirs = @(); ` +
		`foreach ($a in @(if ($adm) { Get-AppxPackage -AllUsers -Name $r.i -ErrorAction SilentlyContinue } else { Get-AppxPackage -Name $r.i -ErrorAction SilentlyContinue })) { $dirs += "$($a.InstallLocation)" }; ` +
		`$nm = "$($r.n)" -replace '[^\x20-\x7E]+$', ''; $cut = $nm.Length -ge 8 -and $nm -ne "$($r.n)"; ` +
		`foreach ($u in $un) { $d = "$($u.DisplayName)"; if ($d -eq $nm -or ($cut -and $d.StartsWith($nm, $oc))) { $dirs += "$($u.InstallLocation)" } }; ` +
		`$hit = $false; foreach ($d in $dirs) { $d = $d.Trim().Trim('"').TrimEnd('\'); ` +
		`if ($d.Length -lt 4 -or @($d -split '\\').Count -lt 3 -or $no -contains $d -or ($d + '\').StartsWith($win, $oc)) { continue }; ` +
		`$d += '\'; if (@($run | Where-Object { $_.StartsWith($d, $oc) }).Count) { $hit = $true; break } }; ` +
		`$say = ($nm -replace '[^\w .()+-]', '').Trim(); if ($say.Length -gt 60) { $say = $say.Substring(0, 60) }; ` +
		`if ($hit -and $say -and $open -notcontains $say) { $open += $say } } } } catch { } }; ` +
		`if ($open.Count) { 'open:' + (@($open | Select-Object -First 5) -join '; ') }; `
)

// otherFirewall sets $o to the firewalls of other makers that Windows'
// Security Center lists as switched on. Such a program switches Windows
// Firewall off on purpose and does that work itself; switching Windows
// Firewall back on under it has two firewalls judge the same connections,
// and the program switches it off again within the hour. Windows Server
// keeps no such list, and then $o is empty. The name is the program's own
// text, so only letters, digits and a few signs of it are kept.
const otherFirewall = `$o = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct -ErrorAction SilentlyContinue | Where-Object { [int]$_.productState -band 0x1000 } | ForEach-Object { ("$($_.displayName)" -replace '[^\w .()+-]', '').Trim() } | Where-Object { $_ } | ForEach-Object { if ($_.Length -gt 60) { $_.Substring(0, 60) } else { $_ } }); `

// fwNow sets $fp to Windows Firewall's three network types as they are in
// force now (the active store): what the computer's own settings and any
// policy make together. The computer's own settings alone can read "on"
// while a policy keeps the firewall off, and "off" while a policy keeps it
// on. Where Windows will not show the active store, its own settings are read.
const fwNow = `$fp = try { @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop) } catch { @(Get-NetFirewallProfile) }; `

// fwPolicy sets $pol to the network types (Domain, Private, Public) for
// which a policy of an organization sets the named value: Group Policy
// (under Policies\Microsoft\WindowsFirewall) or a device management service
// (under FirewallPolicy\Mdm). Group Policy's own template writes one key,
// StandardProfile, for private and public networks together, so that key
// counts for both. Set-NetFirewallProfile changes the computer's
// own settings, and a policy goes before those, so whitehat's fix would not
// take there; the check says so instead of trying (see cfaPolicy). Only
// reading: nothing is written to either key.
func fwPolicy(value string) string {
	return `$pol = @('Domain', 'Private', 'Public' | Where-Object { $n = $_; $k = @('` + fwGroupKey + `', '` + fwMdmKey + `' | ForEach-Object { $_ + $n + 'Profile' }); ` +
		`if ($n -ne 'Domain') { $k += '` + fwGroupKey + `StandardProfile' }; ` +
		`@($k | Where-Object { $null -ne (Get-ItemProperty -LiteralPath $_ -Name ` + value + ` -ErrorAction SilentlyContinue) }).Count }); `
}

// Where the two kinds of policy keep their firewall settings.
const (
	fwGroupKey = `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\`
	fwMdmKey   = `HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\Mdm\`
)

// fwTypes are the names Windows has for its three network types.
var fwTypes = []string{"Domain", "Private", "Public"}

// fwProfiles sets $p to the network types a firewall undo, or a fix of only
// some of them, is for: the ones the check named, which reach it in
// WHITEHAT_TARGET, and only the three names Windows has.
const fwProfiles = `$p = @(($env:WHITEHAT_TARGET -replace '^[^:]*: ', '' -replace '^(off for|allowed by default on) ', '') -split ', ' | ForEach-Object { $_.Trim() } | Where-Object { @('Domain', 'Private', 'Public') -contains $_ }); ` +
	`if (-not $p.Count) { throw 'the log does not say which network types this was for, so nothing was changed' }; `

// Controls is the whole catalogue (see Supported and Control.OS).
var Controls = []Control{
	{
		ID: "firewall-on", Title: "Windows Firewall is on for every network type",
		Why: "With the firewall off, every listening service is reachable from the network it is connected to.",
		Ref: "CIS Controls v8 4.5 (host firewall on end-user devices)",
		Check: otherFirewall + fwNow + fwPolicy("EnableFirewall") + `$off = @($fp | Where-Object { -not $_.Enabled } | ForEach-Object { "$($_.Name)" }); $mine = @($off | Where-Object { $pol -notcontains $_ }); ` +
			`if (-not $off) { 'ok' } elseif ($o) { 'skip:another firewall is switched on here (' + $o[0] + ') and does this work, so whitehat leaves Windows Firewall as that program set it' } ` +
			`elseif (-not $mine) { 'skip:a policy of your organization keeps Windows Firewall off for ' + ($off -join ', ') + ' on this computer, and whitehat cannot change what a policy sets' } else { 'bad:off for ' + ($mine -join ', ') }`,
		Fix:      `Set-NetFirewallProfile -All -Enabled True`,
		Undo:     fwProfiles + `Set-NetFirewallProfile -Name $p -Enabled False`,
		UndoWas:  true,
		Parts:    fwTypes,
		FixPart:  fwProfiles + `Set-NetFirewallProfile -Name $p -Enabled True`,
		Does:     "It switches Windows Firewall on for every network type (home, work and public). Undo switches it off again, only for the network types it was off for before.",
		Safe:     true,
		RestSkip: true,
	},
	{
		ID: "firewall-inbound", Title: "Incoming connections are blocked unless a rule allows them",
		Why: "With 'allow' as the default, the firewall is on in name only.",
		Ref: "CIS Controls v8 4.5 (default-deny host firewall)",
		Check: otherFirewall + fwNow + fwPolicy("DefaultInboundAction") + `$a = @($fp | Where-Object { "$($_.DefaultInboundAction)" -eq 'Allow' } | ForEach-Object { "$($_.Name)" }); $mine = @($a | Where-Object { $pol -notcontains $_ }); ` +
			`if (-not $a) { 'ok' } elseif ($o) { 'skip:another firewall is switched on here (' + $o[0] + ') and does this work, so whitehat leaves Windows Firewall as that program set it' } ` +
			`elseif (-not $mine) { 'skip:a policy of your organization has Windows Firewall allow incoming connections by default on ' + ($a -join ', ') + ' on this computer, and whitehat cannot change what a policy sets' } else { 'bad:allowed by default on ' + ($mine -join ', ') }`,
		Fix:      `Set-NetFirewallProfile -All -DefaultInboundAction Block`,
		Undo:     fwProfiles + `Set-NetFirewallProfile -Name $p -DefaultInboundAction Allow`,
		UndoWas:  true,
		Parts:    fwTypes,
		FixPart:  fwProfiles + `Set-NetFirewallProfile -Name $p -DefaultInboundAction Block`,
		Does:     "It has Windows Firewall turn away incoming connections that no rule allows, for every network type. Programs you allowed keep working. Undo puts back \"allow by default\", only for the network types that had it before.",
		Safe:     true,
		RestSkip: true,
	},
	{
		ID: "defender-realtime", Title: "Microsoft Defender real-time protection is on",
		Why:   "Without real-time protection, malware is only found by a scan someone remembers to run.",
		Ref:   "CIS Controls v8 10.1 (deploy and maintain anti-malware)",
		Check: defender + `elseif ($s.RealTimeProtectionEnabled) { 'ok' } else { 'bad:real-time protection is off' }`,
		Fix:   `Set-MpPreference -DisableRealtimeMonitoring $false`,
		Safe:  true,
	},
	{
		ID: "defender-signatures", Title: "Microsoft Defender's signatures are recent",
		Why:   "Old signatures miss current malware.",
		Ref:   "CIS Controls v8 10.2 (automatic anti-malware signature updates)",
		Check: defender + `elseif ($s.AntivirusSignatureAge -le 3) { 'ok' } else { 'bad:signatures are ' + $s.AntivirusSignatureAge + ' days old' }`,
		Fix:   `Update-MpSignature`,
		Does:  "It has Microsoft Defender fetch its newest signatures from Microsoft.",
		Also:  true,
	},
	{
		// Controlled folder access, in two steps: audit mode stops nothing and
		// notes each change an untrusted program makes in the protected
		// folders; after two weeks the assessment offers cfa-on, with the count
		// of what it would have stopped. Neither is Safe or Also: whitehat
		// never sets them alone.
		ID: "cfa-audit", Title: "Controlled folder access at least notes what would change your folders",
		Why:   "Ransomware works by rewriting the files in your folders; Controlled folder access lets only programs Windows trusts change them.",
		Ref:   "Microsoft Defender Controlled folder access (Windows' own ransomware protection)",
		Check: defender + cfaPolicy + `elseif (@(1, 2, 3, 4) -contains [int](Get-MpPreference -ErrorAction Stop).EnableControlledFolderAccess) { 'ok' } else { 'bad:Controlled folder access is off' }`,
		Fix:   `Set-MpPreference -EnableControlledFolderAccess AuditMode`,
		Undo:  `Set-MpPreference -EnableControlledFolderAccess Disabled`,
		Does:  "It turns on Controlled folder access in audit mode: Microsoft Defender notes each program that changes files in your Documents, Pictures, Desktop and other protected folders without being one Windows trusts, and stops nothing. After two weeks whitehat says how many such changes there were and offers to turn the protection fully on. Undo turns it off again.",
		Press: true,
	},
	{
		ID: "cfa-on", Title: "Controlled folder access stops untrusted programs from changing your folders",
		Why: "In audit mode it only notes what ransomware would do; it stops nothing.",
		Ref: "Microsoft Defender Controlled folder access (Windows' own ransomware protection)",
		Check: defender + cfaPolicy + `else { $m = [int](Get-MpPreference -ErrorAction Stop).EnableControlledFolderAccess; ` +
			`if ($m -eq 1) { 'ok' } elseif ($m -eq 2) { 'bad:it only notes what it would stop (audit mode)' } ` +
			`elseif ($m -eq 0) { 'skip:it is off; turn on audit mode first and let it watch for two weeks' } else { 'skip:it is set to protect disks only' } }`,
		Fix:  `Set-MpPreference -EnableControlledFolderAccess Enabled`,
		Undo: `Set-MpPreference -EnableControlledFolderAccess AuditMode`,
		Does: "It turns Controlled folder access fully on: a program Windows does not trust can no longer change files in your protected folders, which is what ransomware does. If it stops a program you use, Windows Security says so, and you can allow that program there (Virus & threat protection, Ransomware protection, \"Allow an app through Controlled folder access\"). Undo puts it back to audit mode.",
		// It can stop a program the person relies on, so only a press on its
		// own finding sets it, never "Fix protections" or "Fix all".
		Manual: true,
		Press:  true,
	},
	{
		// The check asks Windows what its own last search found and uses no
		// network. The fix has Windows Update search, download and install,
		// from the update service this computer is set to use and with the
		// signature checks Windows Update always makes; whitehat downloads and
		// runs nothing itself. It never restarts the computer, accepts no
		// licence terms and skips an update that would ask a question.
		ID: "windows-updates", Title: "The security updates Windows was offered are installed",
		Why: "A weakness that already has an update is the one attackers use most: the update itself tells them where to look.",
		Ref: "CIS Controls v8 7.3 (automated operating system patch management)",
		Check: `if ((New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired) { 'skip:updates are installed and wait for a restart of this computer' } else { ` +
			`$q = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $q.Online = $false; ` + wuWanted +
			`if ($found.Count) { 'bad:' + $found.Count + ' offered and not installed: ' + ((@($found | ForEach-Object { $_.Title }) | Select-Object -First 3) -join '; ') } else { 'ok' } }`,
		Fix: `$s = New-Object -ComObject Microsoft.Update.Session; $s.ClientApplicationID = 'whitehat'; $q = $s.CreateUpdateSearcher(); ` + wuWanted +
			`$c = New-Object -ComObject Microsoft.Update.UpdateColl; ` +
			`foreach ($u in $found) { if ($u.EulaAccepted -and -not $u.InstallationBehavior.CanRequestUserInput) { [void]$c.Add($u) } }; ` +
			`if ($c.Count -eq 0) { throw 'none of them can be installed without a person: each asks a question or has licence terms to accept' }; ` +
			`$d = $s.CreateUpdateDownloader(); $d.Updates = $c; $r = $d.Download(); if ($r.ResultCode -ne 2 -and $r.ResultCode -ne 3) { throw ('Windows Update could not download them (result ' + $r.ResultCode + ')') }; ` +
			`$i = $s.CreateUpdateInstaller(); $i.Updates = $c; $r = $i.Install(); if ($r.ResultCode -ne 2 -and $r.ResultCode -ne 3) { throw ('Windows Update could not install them (result ' + $r.ResultCode + ')') }`,
		Does:    "It has Windows Update install the security updates Windows was offered. It never restarts the computer; some take effect when you do. An update that asks a question is left for you.",
		Reboot:  true,
		Also:    true,
		Minutes: 50,
		Repeats: true,
	},
	{
		// Programs other than Windows itself. The check and the fix are both
		// winget, the package manager that comes with Windows: it downloads
		// each installer from the address its community source names and
		// checks it against the hash recorded there. whitehat downloads and
		// runs nothing itself, accepts no licence terms and answers no
		// question: a program that asks one is left as it is.
		ID: "program-updates", Title: "The programs winget can update are up to date",
		Why: "Browsers, readers and remote-access programs are attacked through weaknesses that their newer versions have closed.",
		Ref: "CIS Controls v8 7.4 (automated application patch management)",
		Check: winget + wingetRows +
			`if ($pk.Count) { 'bad:' + $pk.Count + $(if ($pk.Count -eq 1) { ' program has' } else { ' programs have' }) + ' a newer version: ' + ((@($pk | ForEach-Object { $_.n }) | Select-Object -First 3) -join '; ') } else { 'ok' } }`,
		// The programs are updated one by one, by the identifier winget's own
		// listing gives, so that two can be left out when the fix was started
		// over SSH: OpenSSH and Tailscale are what that connection runs on,
		// and updating either cuts it in the middle of the work (it did, on
		// the first host this was used on from another). They are updated
		// when whitehat runs on that computer itself.
		Fix: winget + wingetRows +
			`$away = [bool]$env:SSH_CONNECTION; $left = @(); $tried = @(); ` +
			`foreach ($r in $pk) { $id = $r.i; if ($id -eq '') { continue }; ` +
			`if ($away -and $id -match '^(Microsoft\.OpenSSH|Tailscale\.)') { $left += $id; continue }; ` +
			`& $w upgrade --id $id --exact --source winget --silent --disable-interactivity --accept-source-agreements 2>$null | Out-Null; $tried += $r }; ` +
			wingetOpen +
			`$global:LASTEXITCODE = 0; if ($left.Count) { 'left:' + ($left -join ', ') + ' (this connection runs on it; it is updated when whitehat runs on this computer itself)' } }`,
		Does:    "It has winget, the package manager that comes with Windows, update every program it has a newer version of, one at a time. A program that is open, or asks a question, may be left.",
		Also:    true,
		Minutes: 50,
		Repeats: true,
		Every:   24 * time.Hour,
		Partial: true,
	},
	{
		// Programs installed through Chocolatey, which winget does not update.
		// Chocolatey is run only from where the machine's own environment (in
		// the registry, not the account's) says it is installed, and only while
		// that folder can be changed by administrators alone (chocoAt). Its own
		// listing says what is out of date; its own upgrade installs, each
		// package by the script and checksum its source publishes. Pinned
		// packages ("choco pin add") are left as they are. Over SSH, OpenSSH and
		// Tailscale are left for the same reason as with winget.
		ID: "choco-updates", Title: "The programs Chocolatey installed are up to date",
		Why: "A program installed through Chocolatey is not updated by winget or by Windows; it keeps its weaknesses until Chocolatey upgrades it.",
		Ref: "CIS Controls v8 7.4 (automated application patch management)",
		Check: chocoAt + `if (-not $c) { 'skip:Chocolatey is not installed on this computer' } elseif ($cw.Count) { 'skip:' + $cwSaid } else { ` + chocoRows +
			`if ($pk.Count) { 'bad:' + $pk.Count + $(if ($pk.Count -eq 1) { ' package has' } else { ' packages have' }) + ' a newer version: ' + ((@($pk) | Select-Object -First 3) -join '; ') } else { 'ok' } }`,
		Fix: chocoAt + isAdmin + `if (-not $c) { 'stuck:Chocolatey is not installed on this computer' } elseif ($cw.Count) { 'stuck:' + $cwSaid } ` +
			`elseif (-not $adm) { 'stuck:Chocolatey installs only with administrator rights; the scheduled task has them, or start this from a window opened as administrator' } ` +
			`else { $keep = @(); if ($env:SSH_CONNECTION) { $keep = @(@('openssh', 'tailscale') | Where-Object { Test-Path -LiteralPath (Join-Path $cr ('lib\' + $_)) }) }; ` +
			`$ex = @(); if ($keep.Count) { $ex = @('--except=' + ($keep -join ',')) }; ` +
			`& $c upgrade all -y --no-progress --limit-output @ex 2>&1 | Out-Null; $global:LASTEXITCODE = 0; ` +
			`if ($keep.Count) { 'left:' + ($keep -join ', ') + ' (this connection runs on it; it is updated when whitehat runs on this computer itself)' } }`,
		Does:    "It has Chocolatey update every program it installed, not only the ones this finding names. Programs you pinned in Chocolatey are left as they are.",
		Also:    true,
		Minutes: 45,
		Repeats: true,
		Every:   24 * time.Hour,
		Partial: true,
	},
	{
		// Programs installed through scoop, which keeps them in the account's
		// own folder, where winget does not look. scoop's lists of versions are
		// git repositories it refreshes itself ("scoop update"); the check reads
		// them as they are, runs none of scoop's code and changes nothing, and
		// lists older than a day count as out of date, because they cannot say
		// what is new. scoop is a script in the account's own folder, which any
		// program running as that account can change, so the fix runs it only
		// as that account, without administrator rights (Control.You): with
		// them it would hand those rights to such a program. Programs scoop
		// holds ("scoop hold") are left as they are, by scoop itself.
		ID: "scoop-updates", Title: "The programs scoop installed are up to date",
		Why: "A program installed through scoop is not updated by winget or by Windows; it keeps its weaknesses until scoop updates it.",
		Ref: "CIS Controls v8 7.4 (automated application patch management)",
		Check: scoopAt + `if (-not (Test-Path -LiteralPath $s)) { 'skip:scoop is not installed for the account whitehat runs as' } else { ` + scoopRows +
			`if ($pk.Count) { 'bad:' + $pk.Count + $(if ($pk.Count -eq 1) { ' program has' } else { ' programs have' }) + ' a newer version: ' + ((@($pk) | Select-Object -First 3) -join '; ') } ` +
			`elseif (-not $lu -or ((Get-Date) - $lu).TotalHours -gt 24) { 'bad:scoop last refreshed its lists of versions ' + $(if ($lu) { 'on ' + $lu.ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + ' UTC' } else { 'at a time its settings do not say' }) + ', so it does not know what is new' } else { 'ok' } }`,
		Fix: isAdmin + scoopAt + `if (-not (Test-Path -LiteralPath $s)) { 'stuck:scoop is not installed for the account whitehat runs as' } ` +
			`elseif ($adm) { 'stuck:' + ` + youSaid + ` } ` +
			`elseif (@('Restricted', 'AllSigned') -contains "$(Get-ExecutionPolicy)") { 'stuck:PowerShell may not run scripts for this account (its execution policy is ' + "$(Get-ExecutionPolicy)" + '), and scoop is one; scoop asks for RemoteSigned: Set-ExecutionPolicy RemoteSigned -Scope CurrentUser' } ` +
			`else { & $s update 2>&1 | Out-Null; & $s update '*' 2>&1 | Out-Null; $global:LASTEXITCODE = 0 }`,
		Does:    "It has scoop update every program it installed, as you, without administrator rights. Programs you hold in scoop are left as they are.",
		Also:    true,
		You:     true,
		Minutes: 30,
		Repeats: true,
		Every:   24 * time.Hour,
		Partial: true,
	},
	{
		// Programs installed with "npm install -g", which npm keeps in the
		// account's own folder (AppData\Roaming\npm), where winget does not
		// look. npm is found as the account's own path finds it, and runs only
		// as that account (Control.You). Its own listing says what is out of
		// date. The fix installs, for each program, the newest version of the
		// major version it has ("npm install -g <name>@<version>"): a new major
		// version may change how a program works, so that is left to a person
		// and said. Only names and versions of the forms npm uses are passed on.
		ID: "npm-updates", Title: "The programs installed with npm are up to date",
		Why: "A program installed with npm install -g is not updated by winget or by Windows; it keeps its weaknesses until npm updates it.",
		Ref: "CIS Controls v8 7.4 (automated application patch management)",
		Check: isAdmin + npmAt + `if ($adm) { 'skip:' + ` + youSaid + ` } elseif (-not $n) { 'skip:npm is not installed for the account whitehat runs as' } else { ` + npmRows +
			`if ($od.Count) { 'bad:' + $od.Count + $(if ($od.Count -eq 1) { ' program has' } else { ' programs have' }) + ' a newer version: ' + ((@($od) | Select-Object -First 3) -join '; ') } else { 'ok' } }`,
		Fix: isAdmin + npmAt + `if ($adm) { 'stuck:' + ` + youSaid + ` } elseif (-not $n) { 'stuck:npm is not installed for the account whitehat runs as' } else { ` + npmRows + npmPlan +
			`if (-not $pk.Count) { if ($mj.Count) { 'stuck:only new major versions are left (' + ($mj -join '; ') + '). A new major version can change how a program works, so whitehat leaves it to you: npm install -g <name>@latest, in your own window' } } ` +
			`else { foreach ($p in $pk) { & $n install -g ($p.n + '@' + $p.to) --no-fund --no-audit 2>&1 | Out-Null }; $global:LASTEXITCODE = 0; ` +
			`$lf = @(); if ($mj.Count) { $lf += ($mj -join '; ') + ' (a new major version can change how a program works; whitehat leaves it to you)' }; ` +
			`if ($nr.Count) { $lf += ($nr -join ', ') + ' (installed from a folder of your own, git, a file or another registry, not from npm''s; whitehat leaves it to you)' }; ` +
			`if ($lf.Count) { 'left:' + ($lf -join '; ') } } }`,
		Does:    "It has npm update each program installed with npm install -g to the newest release of the major version it has, as you. New major versions are left for you.",
		Also:    true,
		You:     true,
		Minutes: 20,
		Repeats: true,
		Every:   24 * time.Hour,
		Partial: true,
	},
	{
		// Programs that carry their maker's own updater, for when the maker
		// has published a build that winget has not taken in yet: Tailscale
		// ("tailscale update", which fetches the maker's signed installer) and
		// Docker Desktop ("docker desktop update"). Both are run from their
		// install folders under Program Files, which only administrators can
		// change; Docker's per-account plugin folder is not used. The list is
		// fixed here. Over SSH, Tailscale is left: the connection may run on it.
		// Both restart when they update: Tailscale's connections drop for a
		// moment, and Docker Desktop stops the containers it runs until it is
		// back. Docker Desktop is asked only while it is running. The fix
		// waits for each to run again, and says "down:" when one does not: a
		// program whitehat's own update stopped, which a person must hear of.
		// The check is "ok" when nothing that answered has a newer build, also
		// when Docker Desktop could not be asked because it is not running;
		// anything else that could not be asked makes it "could not be checked".
		//
		// Google Chrome, installed for the whole computer, is asked through
		// Google's own updater (googleAsk), as Chrome's About page asks it:
		// winget can take an installed Chrome for another channel of it and
		// leave it, and Google's updater runs on its own only from a task it
		// set up, which may be gone. Chrome goes first: its install is quick
		// and leaves the most time to the others. An open Chrome finishes its
		// update when it is next started, and the result says so.
		ID: "maker-updates", Title: "Tailscale, Docker Desktop and Google Chrome run their makers' newest builds",
		Why: "A maker's fixed build is out before package managers take it in; until it is installed the weakness it fixes stays.",
		Ref: "CIS Controls v8 7.4 (automated application patch management)",
		Check: makerLook + `if (-not $hasTs -and -not $hasDd -and -not $hasCh) { 'skip:none of Tailscale, Docker Desktop and Google Chrome (for the whole computer) is installed here' } ` +
			`elseif ($new.Count) { 'bad:' + $new.Count + $(if ($new.Count -eq 1) { ' program has' } else { ' programs have' }) + ' a newer build from its maker: ' + ($new -join '; ') } ` +
			`elseif ($not.Count) { 'skip:could not ask ' + ($not -join '; ') } elseif ($ans.Count) { 'ok' } else { 'skip:Docker Desktop is not running, so it could not be asked' }`,
		Fix: makerLook + `$end = (Get-Date).AddMinutes(27); $left = @(); $down = @(); ` +
			`if ($chNew) { try { $g = GoogleAsk $true; if ($g.v -eq 14 -and @(Get-Process -Name chrome -ErrorAction SilentlyContinue).Count) { $left += 'Google Chrome (it is open: its update finishes when Chrome is closed and opened again)' } } catch { } }; ` +
			`if ($tsNew) { if ($env:SSH_CONNECTION) { $left += 'Tailscale (this connection may run on it; it is updated when whitehat runs on this computer itself)' } else { ` +
			`& $ts update --yes 2>&1 | Out-Null; $t5 = (Get-Date).AddMinutes(5); ` +
			`do { Start-Sleep -Seconds 15; $sv = Get-Service -Name Tailscale -ErrorAction SilentlyContinue; $tv = "$(@(& $ts version 2>$null)[0])".Trim() } until (($sv -and $sv.Status -eq 'Running' -and $tv -eq $tsTo) -or (Get-Date) -gt $t5); ` +
			`if (-not ($sv -and $sv.Status -eq 'Running')) { $down += 'Tailscale (its service has not started again, so this computer is off the tailnet)' } } }; ` +
			`if ($ddNew) { & $dd desktop update --quiet 2>&1 | Out-Null; ` +
			`do { Start-Sleep -Seconds 30; $o = (@(& $dd desktop update --check-only 2>&1) | ForEach-Object { "$_" }) -join ' ' } until ($o -match 'already the latest' -or (Get-Date) -gt $end); ` +
			`if ($o -match 'not running|not started|cannot connect') { $down += 'Docker Desktop (it has not started again; the containers it runs are stopped with it)' } }; ` +
			`$global:LASTEXITCODE = 0; if ($down.Count) { 'down:' + ($down -join '; ') + $(if ($left.Count) { '; left alone: ' + ($left -join ', ') } else { '' }) } elseif ($left.Count) { 'left:' + ($left -join ', ') }`,
		Does:    "If Tailscale, Docker Desktop or Google Chrome has a newer build from its maker, it has that maker's own updater install it. Tailscale and Docker Desktop restart: Tailscale's connections drop for a moment, and Docker Desktop's containers stop until it is back. Docker Desktop is asked only while it is running. Google Chrome is updated by Google's updater, as Chrome's About page does; an open Chrome finishes the update when you close it and open it again.",
		Also:    true,
		Minutes: 30,
		Repeats: true,
		Every:   24 * time.Hour,
		Partial: true,
	},
	{
		// Linux. The check reads the package manager's own local lists and
		// uses no network. Lists that are missing, or that no "apt-get update"
		// has confirmed in 7 days, say nothing about what is offered now, so
		// the answer is then "could not be checked" and never "ok". (apt sets
		// the change time of each Release file at every update that reached
		// its server, also when nothing was new.) The fix is the distribution's own tool for
		// installing security updates without a person: unattended-upgrade on
		// Debian and Ubuntu, "dnf upgrade --security" on Fedora and its
		// relatives. It fetches from the sources this computer is set to use,
		// with the signature checks the package manager always makes. It
		// never restarts the computer.
		ID: "linux-updates", Title: "The security updates this Linux system was offered are installed",
		Why: "A weakness that already has an update is the one attackers use most: the update itself tells them where to look.",
		Ref: "CIS Controls v8 7.3 (automated operating system patch management)",
		Check: `if command -v apt-get >/dev/null 2>&1; then L=/var/lib/apt/lists; ` +
			`[ -n "$(find $L -maxdepth 1 -type f -name '*Release' 2>/dev/null | head -n 1)" ] || { echo 'this computer has no package lists, so the updates it is offered are not known; "apt-get update" fetches them' >&2; exit 1; }; ` +
			`[ -n "$(find $L -maxdepth 1 -type f -name '*Release' -ctime -7 2>/dev/null | head -n 1)" ] || { echo 'the package lists were last refreshed more than 7 days ago, so the updates offered now are not known; "apt-get update" refreshes them' >&2; exit 1; }; ` +
			`n=$(apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | grep -ci '^Inst .*security'); ` +
			`elif command -v dnf >/dev/null 2>&1; then out=$(dnf -q -C updateinfo list --security 2>/dev/null) || { echo 'skip:dnf has no list of updates yet; it makes one at its next run'; exit 0; }; n=$(printf '%s\n' "$out" | grep -c '[^[:space:]]'); ` +
			`else echo 'skip:this system uses neither apt nor dnf'; exit 0; fi; ` +
			`if [ "$n" -gt 0 ]; then echo "bad:$n security updates are offered and not installed"; else echo ok; fi`,
		Fix: `set -e; if command -v apt-get >/dev/null 2>&1; then ` +
			`command -v unattended-upgrade >/dev/null 2>&1 || { echo 'stuck:the package unattended-upgrades is not installed, so whitehat has no updater to run; install it, or update by hand'; exit 0; }; ` +
			`apt-get update -qq; DEBIAN_FRONTEND=noninteractive unattended-upgrade; ` +
			`else dnf -y -q upgrade --security; fi`,
		Does:    "It has the system's own updater (unattended-upgrade, or dnf) install the security updates it was offered. It never restarts the computer.",
		OS:      "linux",
		Also:    true,
		Minutes: 50,
		Repeats: true,
		Every:   24 * time.Hour,
		Partial: true,
	},
	{
		ID: "smb1-off", Title: "The SMBv1 file-sharing server is off",
		Why:   "SMBv1 is the protocol WannaCry and NotPetya spread through; nothing current needs it.",
		Ref:   "CIS Controls v8 4.8 (disable unnecessary services); Microsoft and CISA advise disabling SMBv1",
		Check: `if ((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) { 'bad:the SMBv1 server protocol is enabled' } else { 'ok' }`,
		Fix:   `Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force`,
		Undo:  `Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force`,
		Also:  true,
	},
	{
		ID: "guest-off", Title: "The built-in Guest account is disabled",
		Why:   "An enabled Guest account is a sign-in that needs no password.",
		Ref:   "CIS Controls v8 4.7 (manage default accounts)",
		Check: `$g = ` + guest + `; if ($g -and $g.Enabled) { 'bad:the Guest account is enabled' } else { 'ok' }`,
		Fix:   guest + ` | Disable-LocalUser`,
		Undo:  guest + ` | Enable-LocalUser`,
		Also:  true,
	},
	{
		ID: "uac-on", Title: "User Account Control is on",
		Why:    "With UAC off, every program an administrator starts has full administrator rights.",
		Ref:    "CIS Controls v8 5.4 (restrict administrator privileges); Microsoft security baseline",
		Check:  `if ((Get-ItemProperty ` + uacKey + `).EnableLUA -eq 0) { 'bad:User Account Control is switched off' } else { 'ok' }`,
		Fix:    `Set-ItemProperty ` + uacKey + ` -Name EnableLUA -Value 1`,
		Undo:   `Set-ItemProperty ` + uacKey + ` -Name EnableLUA -Value 0`,
		Reboot: true,
		Safe:   true,
	},
	{
		ID: "uac-prompt", Title: "Administrators are asked before a program is elevated",
		Why:   "With the prompt off, malware running as you can make itself administrator silently.",
		Ref:   "CIS Controls v8 5.4 (restrict administrator privileges); Microsoft security baseline",
		Check: `if ((Get-ItemProperty ` + uacKey + `).ConsentPromptBehaviorAdmin -eq 0) { 'bad:administrators are elevated without any prompt' } else { 'ok' }`,
		Fix:   `Set-ItemProperty ` + uacKey + ` -Name ConsentPromptBehaviorAdmin -Value 5`,
		Undo:  `Set-ItemProperty ` + uacKey + ` -Name ConsentPromptBehaviorAdmin -Value 0`,
		Safe:  true,
	},
	{
		// whitehat protecting itself: its inventories, reports and charter
		// say where this network is weak, and a changed charter changes what
		// whitehat is allowed to do.
		ID: "env-acl", Title: "Only you, administrators and the system can change whitehat's environment folder",
		Why: "Anyone who can write there can rewrite the charter, plant a false inventory or read where your hosts are weak.",
		Ref: "CIS Controls v8 3.3 (data access control lists)",
		Check: `$t = $env:WHITEHAT_TARGET; $acl = Get-Acl -LiteralPath $t; $sid = [Security.Principal.SecurityIdentifier]; ` +
			`$ok = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value, $acl.GetOwner($sid).Value); ` +
			`$bad = @($acl.GetAccessRules($true, $true, $sid) | Where-Object { $_.AccessControlType -eq 'Allow' -and ([int]$_.FileSystemRights -band 0x500D0046) -and ($ok -notcontains $_.IdentityReference.Value) } | ` +
			`ForEach-Object { try { $_.IdentityReference.Translate([Security.Principal.NTAccount]).Value } catch { $_.IdentityReference.Value } } | Select-Object -Unique); ` +
			`if ($bad) { 'bad:these can also change it: ' + ($bad -join ', ') } else { 'ok' }`,
		Fix: `$t = $env:WHITEHAT_TARGET; $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $own = (Get-Acl -LiteralPath $t).GetOwner([Security.Principal.SecurityIdentifier]).Value; ` +
			`& ([Environment]::SystemDirectory + '\icacls.exe') $t /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*${me}:(OI)(CI)F" "*${own}:(OI)(CI)F" | Out-Null; if ($LASTEXITCODE -ne 0) { throw 'icacls failed' }`,
		Undo:        `& ([Environment]::SystemDirectory + '\icacls.exe') $env:WHITEHAT_TARGET /inheritance:e | Out-Null`,
		Manual:      true,
		NeedsTarget: true,
	},
}

// Result is the outcome for one control.
type Result struct {
	Control
	State  string // ok, bad, skip, error; after a fix: fixed, failed; left: wrong, and left so on purpose
	Detail string
	// Part: a failed fix that did change something before it stopped.
	Part bool
}

// Runner runs one fixed command on this computer and returns what it printed.
// target is the environment folder, handed over in an environment variable so
// that it is never part of a command line.
type Runner func(ctx context.Context, command, target string) (string, error)

func check(ctx context.Context, run Runner, c Control, target string) Result {
	r := Result{Control: c}
	if c.NeedsTarget && target == "" {
		r.State, r.Detail = "skip", "needs an environment folder (-env)"
		return r
	}
	out, err := run(ctx, c.Check, target)
	if err != nil {
		r.State, r.Detail = "error", "could not be checked: "+oneLine(err.Error())
		return r
	}
	last := lastLine(out)
	state, detail, _ := strings.Cut(last, ":")
	switch state {
	case "ok", "bad", "skip":
		r.State, r.Detail = state, oneLine(detail)
	default:
		r.State, r.Detail = "error", "unexpected answer: "+oneLine(last)
	}
	return r
}

// lastLine is the last line of an answer that is not empty.
func lastLine(out string) string {
	last := ""
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			last = l
		}
	}
	return last
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(feeds.Clean(s)), " ")
	if len(s) > 300 {
		s = wording.Cut(s, 300)
	}
	return s
}

// Check looks at every control and changes nothing.
func Check(ctx context.Context, run Runner, target string) []Result {
	out := make([]Result, 0, len(Controls))
	for _, c := range Controls {
		if c.here() {
			out = append(out, check(ctx, run, c, target))
		}
	}
	return out
}

// Options for Apply.
type Options struct {
	Target string   // environment folder, or ""
	Only   []string // control IDs; empty: every control that is not Manual
	LogDir string   // where the log is appended
	Mode   string   // recorded in the log: asked, unattended
	Where  string   // the computer acted on, for the log; empty: this one
	Now    time.Time
	// Alone: nobody asked for this run. Only the controls marked Safe are
	// looked at, and Leave names those among them the owner said to leave as
	// they are (control ID -> why, in words).
	Alone bool
	Leave map[string]string
	// Ask, with Alone, is asked once a control is wrong and about to be fixed:
	// why it is to be left as it is after all, or "".
	Ask func(id string) string
	// Also: with Alone, the controls marked Also that the charter names
	// (auto_actions_also). A name that is not such a control adds nothing.
	Also []string
	// Clock is the time now, for how long a run alone has taken; nil is the
	// computer's clock. (Now is when the run started, as the log has it.)
	Clock func() time.Time
	// User: this run is as the person, without administrator rights
	// ("remediate -user"), and looks only at the updaters of their own folder
	// (Control.You). Every other run leaves those out.
	User bool
	// Pick, when set, leaves out every control it says no to: a run that has
	// only time for the quick ones, or takes only those that install updates.
	Pick func(Control) bool
	// Away: the run is on another host, over SSH (Where names it). The
	// environment folder is this computer's and is not handed over.
	Away bool
	// Finding is the key of the finding whose fix this is, for the log, so
	// that what whitehat did can say how to undo it; "" for a run of the
	// catalogue's protections.
	Finding string
	// one: a person's or a finding's fix of a single control (ApplyOne), for
	// which the log also says that there was nothing left to do.
	one bool
}

// alone reports whether nobody asked for the change.
func (o Options) alone() bool { return o.Alone || o.Mode == ModeAlone }

// beyond is which of the control's parts now names and before does not. It is
// empty for a control without parts, and when nothing says how it was before.
func (c Control) beyond(now, before string) []string {
	if before == "" || c.FixPart == "" {
		return nil
	}
	var out []string
	for _, p := range c.Parts {
		if hasWord(now, p) && !hasWord(before, p) {
			out = append(out, p)
		}
	}
	return out
}

// only is what the check said, about just those parts.
func (c Control) only(said string, parts []string) string {
	at := len(said)
	for _, p := range c.Parts {
		if i := strings.Index(said, p); i >= 0 && i < at {
			at = i
		}
	}
	return said[:at] + strings.Join(parts, ", ")
}

func hasWord(s, word string) bool {
	return slices.Contains(strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) }), word)
}

// Down is what Apply writes into a failed update's detail when the fix says
// ("down:") that a program its update restarted has not started again: whitehat's
// own action stopped it, and the agent's list tells the person at once.
const Down = "not running again after its update: "

// aloneBudget is how long the fixes of one run alone may take together,
// counted by the longest each may take (Control.Minutes). The scheduled task
// stops a run after an hour, and an update cut off in the middle is worse
// than one that waits for the next run.
const aloneBudget = 55 * time.Minute

// aloneOrder is the catalogue in the order a run alone takes it: first the
// controls whose fix is quick, as the catalogue lists them; then those that
// install updates, the one tried alone longest ago first. One update that
// fails every hour so does not keep the others from their turn.
func aloneOrder(dir, where string) []Control {
	var quick, long []Control
	at := map[string]time.Time{}
	for _, c := range Controls {
		if c.Minutes > 3 {
			long = append(long, c)
			at[c.ID] = lastTry(dir, c.ID, where)
		} else {
			quick = append(quick, c)
		}
	}
	sort.SliceStable(long, func(i, j int) bool { return at[long[i].ID].Before(at[long[j].ID]) })
	return append(quick, long...)
}

// Apply checks every control and fixes the ones that are wrong and selected,
// then checks each fixed one again. A control that is fine is left alone.
func Apply(ctx context.Context, run Runner, opt Options) []Result {
	only := map[string]bool{}
	for _, id := range opt.Only {
		only[id] = true
	}
	clock := opt.Clock
	if clock == nil {
		clock = time.Now
	}
	start := clock()
	order := Controls
	if opt.Alone {
		order = aloneOrder(opt.LogDir, opt.Where)
	}
	if opt.Away {
		opt.Target = ""
	}
	tookBack := func(id string) bool {
		_, ok := LoadUndone(opt.LogDir).Leaves(!opt.Away, opt.Where, "control", id)
		return ok
	}
	out := make([]Result, 0, len(Controls))
	for _, c := range order {
		if !c.here() || c.You != opt.User || (opt.Alone && !c.MayAlone(opt.Also)) || (opt.Pick != nil && !opt.Pick(c)) {
			continue
		}
		r := check(ctx, run, c, opt.Target)
		if opt.Alone && r.State == "bad" {
			why := opt.Leave[c.ID]
			if why == "" && opt.Ask != nil {
				why = opt.Ask(c.ID)
			}
			if why != "" {
				r.State, r.Detail = "left", r.Detail+"; left as it is: "+why
				out = append(out, r)
				continue
			}
		}
		// Asked without -only, the protections are put right, and no update
		// is installed: an update restarts programs and may take an hour, so
		// it runs only when named (-only, "Fix this"), or alone when ticked.
		selected := only[c.ID] || (len(only) == 0 && !c.Manual && (opt.Alone || !c.Repeats))
		if r.State == "ok" && selected && (opt.one || (!opt.alone() && tookBack(c.ID))) {
			// Asked for again, and right already: from now on whitehat keeps it so.
			appendLog(opt.LogDir, logEntry{At: opt.Now, ID: c.ID, Where: opt.Where, Action: "fix", Outcome: "already", Mode: opt.Mode, Finding: opt.Finding, Local: !opt.Away})
		}
		if r.State != "bad" || !selected {
			if r.State == "bad" && c.Manual {
				r.Detail += " (not fixed: this one must be named with -only " + c.ID + ")"
			} else if r.State == "bad" && c.Repeats && !opt.Alone {
				r.Detail += " (not installed: an update runs only when named, with -only " + c.ID + ")"
			}
			out = append(out, r)
			continue
		}
		if opt.Alone && c.Every > 0 {
			if at := lastTry(opt.LogDir, c.ID, opt.Where); !at.IsZero() && opt.Now.Sub(at) < c.Every {
				r.Detail += "; whitehat tried at " + at.UTC().Format("2006-01-02 15:04 UTC") + " and tries again a day after that"
				out = append(out, r)
				continue
			}
		}
		if opt.Alone && c.Minutes > 3 {
			if took := clock().Sub(start); took+time.Duration(c.Minutes)*time.Minute > aloneBudget {
				r.Detail += "; waits for the next run: what is left of this one is too short for it"
				out = append(out, r)
				continue
			}
		}
		out = append(out, fixOne(ctx, run, c, r, opt))
	}
	return out
}

// fixOne makes the fix of c, which its check found wrong (r), checks it again
// and writes down what came of it. When nobody asked, what the owner took back
// is left as it is. That is looked up here, right before the change, and not
// at the start of a run that may take minutes.
func fixOne(ctx context.Context, run Runner, c Control, r Result, opt Options) Result {
	if c.Undo != "" {
		defer Hold(ctx)()
	}
	command, target := c.Fix, opt.Target
	var keep *word // the part of it that was taken back, and stays so
	if opt.alone() {
		if w, ok := LoadUndone(opt.LogDir).leaves(!opt.Away, opt.Where, "control", c.ID); ok {
			rest := c.beyond(r.Detail, w.before)
			if len(rest) == 0 {
				r.State, r.Detail = "left", r.Detail+"; left as it is: "+TookBack(w.At)
				return r
			}
			keep, command, target = &w, c.FixPart, strings.Join(rest, ", ")
			r.Detail = c.only(r.Detail, rest)
		}
	}
	was := r.Detail
	fctx := ctx
	if c.Minutes > 0 {
		fctx = context.WithValue(ctx, minutesKey{}, c.Minutes)
	}
	// A fix that waits for a restart may answer "skip" afterwards: what
	// it installed is there, and the check has nothing to say until then.
	said, err := run(fctx, command, target)
	// A fix may say what it left alone on purpose; that goes with the result.
	left, _ := strings.CutPrefix(lastLine(said), "left:")
	if left == lastLine(said) {
		left = ""
	}
	if err != nil {
		r.State, r.Detail = "failed", was+"; the fix failed: "+oneLine(err.Error())
	} else if why, stopped := strings.CutPrefix(lastLine(said), "down:"); stopped && c.Repeats {
		// The update restarted a program and it has not come back.
		r.State, r.Detail = "failed", was+"; "+Down+oneLine(why)
	} else if why, cannot := strings.CutPrefix(lastLine(said), "stuck:"); cannot && c.Partial {
		// The fix says itself that it has nothing to work with.
		r.State, r.Detail = "stuck", was+"; "+oneLine(why)
	} else if again := check(ctx, run, c, opt.Target); again.State == "ok" || (c.Reboot && again.State == "skip") {
		r.State, r.Detail = "fixed", "was: "+was
		if c.Reboot {
			r.Detail += "; takes effect after a restart"
		}
	} else if c.RestSkip && again.State == "skip" {
		// What whitehat can change is put right; the check names what
		// is left and why whitehat cannot change it.
		r.State, r.Detail = "fixed", "was: "+was+"; what is left: "+again.Detail
	} else if keep != nil && again.State == "bad" && len(c.beyond(again.Detail, keep.before)) == 0 {
		r.State, r.Detail = "fixed", "was: "+was+"; what you took back stays as it is: "+again.Detail
	} else if before, after := count(was), count(again.Detail); c.Partial && again.State == "bad" && before > 0 && after >= 0 && after < before {
		rest := "what is left needs a person: "
		if after > 0 && leftAlone(left) >= after {
			rest = "what is left, it leaves alone on purpose: "
		}
		r.State, r.Detail = "fixed", "was: "+was+"; "+rest+again.Detail
		if open := openNow(said); len(open) > 0 {
			r.Detail += "; " + openWords(open, opt.Alone)
		}
	} else if n := count(again.Detail); c.Partial && again.State == "bad" && n > 0 && leftAlone(left) >= n {
		// Everything still waiting is what the fix leaves alone on
		// purpose (said below, with the reason): nobody is needed.
		r.State, r.Detail = Held, again.Detail+"; nothing was installed, because all of it is left alone on purpose"
	} else if open := openNow(said); c.Partial && again.State == "bad" && len(open) > 0 {
		// The fix found some of what is still waiting open: that is
		// said by name, with what to do about it.
		r.State, r.Detail = "stuck", again.Detail+"; the updater ran and installed none of them; "+openWords(open, opt.Alone)
		if n := count(again.Detail); n < 0 || n > len(open)+leftAlone(left) {
			r.Detail += "; each of the others needs a person (a question it asks, a package held back)"
		}
	} else if c.Partial && again.State == "bad" {
		r.State, r.Detail = "stuck", again.Detail+"; the updater ran and installed none of them, so each needs a person (a program that is open, a question it asks, a package held back)"
	} else {
		r.State, r.Detail = "failed", was+"; the fix ran but the check still says: "+again.Detail
	}
	if left != "" && err == nil {
		r.Detail += "; left alone: " + oneLine(left)
	}
	if opt.Alone && r.State == "fixed" && !c.Repeats {
		if before := lastAlone(opt.LogDir, c.ID, opt.Where, opt.Now.Add(-againWithin)); !before.IsZero() {
			r.Detail += "; whitehat had already switched this back on at " + before.UTC().Format("2006-01-02 15:04 UTC") + ", so something keeps switching it off"
		}
	}
	appendLog(opt.LogDir, logEntry{At: opt.Now, ID: c.ID, Where: opt.Where, Action: "fix", Outcome: r.State, Detail: r.Detail, Mode: opt.Mode, Finding: opt.Finding, Local: !opt.Away})
	if keep != nil {
		// The rest is still taken back, and since then.
		appendLog(opt.LogDir, logEntry{At: keep.At, ID: c.ID, Where: opt.Where, Was: keep.before, Action: "undo", Outcome: "undone", Mode: keep.Mode, Local: !opt.Away})
	}
	return r
}

// Undo reverses one fix that the log shows whitehat made.
func Undo(ctx context.Context, run Runner, id string, opt Options) error {
	for _, c := range Controls {
		if c.ID != id {
			continue
		}
		if c.Undo == "" {
			return fmt.Errorf("whitehat does not switch %q off again; change it in Windows Security if you must", c.Title)
		}
		defer Hold(ctx)()
		if !lastFixed(opt.LogDir, id, opt.Where) {
			return fmt.Errorf("%s does not show that whitehat fixed %s, so there is nothing of its own to undo", LogWords, id)
		}
		target, back := opt.Target, ""
		if c.UndoWas {
			if target = lastWas(opt.LogDir, id, opt.Where); target == "" {
				return fmt.Errorf("%s does not say how %s was before whitehat fixed it, so whitehat cannot put that back; nothing was changed", LogWords, id)
			}
			back = target
		}
		_, err := run(ctx, c.Undo, target)
		outcome := "undone"
		if err != nil {
			outcome = "undo failed"
		}
		appendLog(opt.LogDir, logEntry{At: opt.Now, ID: id, Was: back, Action: "undo", Outcome: outcome, Mode: opt.Mode, Where: opt.Where, Local: !opt.Away})
		return err
	}
	return fmt.Errorf("unknown control %q", id)
}

// lastWas is what the check said before whitehat's last fix of the control,
// as the log keeps it ("was: off for Public; ..."), or "".
func lastWas(dir, id, where string) string {
	b, err := readLog(dir, elevated())
	if err != nil {
		return ""
	}
	was := ""
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) != nil || e.ID != id || e.Target != "" || e.Where != where || !e.changed() {
			continue
		}
		was = e.was()
	}
	return was
}

// LogName is the record of every change, one JSON object per line.
const LogName = "remediation-log.jsonl"

// Held is a fix's result when everything it found is what it leaves alone
// on purpose, such as OpenSSH updated over SSH: nothing was done and nobody
// is needed. It is no failure, and not "stuck" either.
const Held = "held"

// LogWords is how the log is named to a person. A run with administrator
// rights keeps it in whitehat's admin folder and any other in the environment
// folder (see LogPath), so neither place is named.
const LogWords = "whitehat's log of changes"

type logEntry struct {
	At      time.Time `json:"at"`
	ID      string    `json:"control"`
	Target  string    `json:"target,omitempty"`  // a targeted fix: the service, task or entry
	Where   string    `json:"host,omitempty"`    // empty: the computer the log is on
	Was     string    `json:"was,omitempty"`     // the earlier setting, for undo; in an undo, what is back (Control.UndoWas)
	Command string    `json:"command,omitempty"` // a command that was not compiled in (a model's draft)
	Undo    string    `json:"undo,omitempty"`    // what its author said reverses it
	Action  string    `json:"action"`
	Outcome string    `json:"outcome"`
	Detail  string    `json:"detail,omitempty"`
	Mode    string    `json:"mode"`
	Finding string    `json:"finding,omitempty"` // the finding whose fix this was
	Local   bool      `json:"local,omitempty"`   // made on the computer the log is on (see taken.go); not in logs before 0.3.81
	// Until is when the change ends by itself (a block for 7 days); nil: it
	// stands until somebody takes it back.
	Until *time.Time `json:"until,omitempty"`
}

// LogCommand records a command that did not come from this package's
// catalogue: a model's draft that a person approved (see internal/fix).
func LogCommand(dir string, at time.Time, where, source, command, undo, outcome, detail string) {
	appendLog(dir, logEntry{At: at, ID: source, Where: where, Command: command, Undo: undo, Action: "command", Outcome: outcome, Detail: oneLine(detail), Mode: "asked"})
}

// LogFix records a fix that whitehat made with its own code rather than with a
// command of this catalogue (internal/fix, native.go), as a targeted fix is
// recorded: so that the page shows the finding fixed (Settled) and UndoOne's
// counterpart finds what was there before (LastFix). outcome is "fixed",
// "failed" or "already"; finding is the key of the finding it was for.
func LogFix(dir string, at time.Time, kind, target, where, was, outcome, detail, mode, finding string) {
	if mode == "" {
		mode = "asked"
	}
	appendLog(dir, logEntry{At: at, ID: kind, Target: target, Where: where, Was: was, Action: "fix", Outcome: outcome, Detail: oneLine(detail), Mode: mode, Finding: finding, Local: true})
}

// LogUndo records that such a fix, which is always one of this computer, was
// undone; outcome is "undone" or "undo failed".
func LogUndo(dir string, at time.Time, kind, target, where, outcome string) {
	appendLog(dir, logEntry{At: at, ID: kind, Target: target, Where: where, Action: "undo", Outcome: outcome, Mode: "asked", Local: true})
}

// BlockKind is the kind of fix that blocks one address at this computer's
// firewall (internal/fix, native.go; internal/contain).
const BlockKind = "block-address"

// LogBlock records a block of one address that no finding's fix made: by the
// live watch alone (mode ModeAlone), or by a person with "whitehat contain".
// until is when it ends by itself; the zero time: when somebody takes it off.
func LogBlock(dir string, at time.Time, addr, where, detail, mode string, until time.Time) {
	if mode == "" {
		mode = "asked"
	}
	e := logEntry{At: at, ID: BlockKind, Target: addr, Where: where, Was: "unblocked", Action: "fix", Outcome: "fixed", Detail: oneLine(detail), Mode: mode, Local: true}
	if !until.IsZero() {
		until = until.UTC()
		e.Until = &until
	}
	appendLog(dir, e)
}

// LogBlockEnded records that such a block came off because its time was up:
// nobody took it back, so whitehat may block the address again.
func LogBlockEnded(dir string, at time.Time, addr, where string) {
	for _, h := range blockedUnder(dir, addr, where) {
		appendLog(dir, logEntry{At: at, ID: BlockKind, Target: addr, Where: h, Action: "undo", Outcome: expired, Mode: ModeAlone, Local: true})
	}
}

// LogUnblocked records that a person took the block of addr off.
func LogUnblocked(dir string, at time.Time, addr, where string) {
	for _, h := range blockedUnder(dir, addr, where) {
		LogUndo(dir, at, BlockKind, addr, h, "undone")
	}
}

// blockedUnder is under which names of this computer the log has the block of
// addr standing: a run that could not tell which host of the charter this is
// logs none. It is where when the log has none standing.
func blockedUnder(dir, addr, where string) []string {
	var out []string
	if b, err := readLog(dir, elevated()); err == nil {
		for _, w := range lastWords(b, logEntry.changed) {
			if w.ID == BlockKind && w.Target == addr && w.Action == "fix" && w.Outcome == "fixed" {
				out = append(out, w.Where)
			}
		}
	}
	if len(out) == 0 {
		return []string{where}
	}
	sort.Strings(out)
	return out
}

// Blocks gives the addresses whose block stands, as the log has it, and when
// each ends by itself (the zero time: when somebody takes it off). The record
// of the blocks (internal/contain) is in the environment folder, where a
// program running as the owner can write: it could bring a block's end
// forward, or have it never end. The log a run with administrator rights goes
// by cannot be changed so.
func Blocks(dir string) map[string]time.Time {
	out := map[string]time.Time{}
	b, err := readLog(dir, elevated())
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) != nil || e.ID != BlockKind || !e.changed() {
			continue
		}
		delete(out, e.Target)
		if e.Action == "fix" && e.Outcome == "fixed" {
			out[e.Target] = time.Time{}
			if e.Until != nil {
				out[e.Target] = *e.Until
			}
		}
	}
	return out
}

// LastFix says what was there before the last fix of that kind and target on
// that host, when the last thing the log says about it is that whitehat made
// it and it took.
func LastFix(dir, kind, target, where string) (was string, ok bool) {
	e, ok := lastTargeted(dir, kind, target, where)
	return e.Was, ok
}

// LoggedWas gives what was there before each fix of that kind and target on
// that host, also of one that did only part, as far as this run may go by the
// log (see lastTargeted).
func LoggedWas(dir, kind, target, where string) []string {
	b, err := readLog(dir, elevated())
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.ID == kind && e.Target == target && e.Where == where && e.Action == "fix" && e.Was != "" {
			out = append(out, e.Was)
		}
	}
	return out
}

// lastTry is when whitehat last tried that control's fix alone on that host,
// or the zero time.
func lastTry(dir, id, where string) time.Time {
	b, err := readLog(dir, false)
	if err != nil {
		return time.Time{}
	}
	var at time.Time
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.ID == id && e.Where == where && e.Action == "fix" && e.Mode == ModeAlone && e.At.After(at) {
			at = e.At
		}
	}
	return at
}

// lastFixed reports whether the last thing the log says about that control on
// that host ("" is the computer the log is on) is that whitehat fixed it. A
// fix made on another host is not this one's to undo.
func lastFixed(dir, id, where string) bool {
	// An undo with administrator rights goes only by what such a run wrote.
	b, err := readLog(dir, elevated())
	if err != nil {
		return false
	}
	fixed := false
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.ID == id && e.Target == "" && e.Where == where && e.changed() {
			fixed = e.Action == "fix" && e.Outcome == "fixed"
		}
	}
	return fixed
}

// FolderWarning checks, on this computer, whether people other than
// administrators, the system and the folder's owner can change the
// environment folder. An elevated run trusts what is in that folder (the
// charter, the findings, the proposals), so this says so before it acts.
// It returns "" when the folder is fine or the check cannot run here.
//
// It warns and does not refuse, for now: folders on a data drive often
// allow this by default, and refusing would stop people who have not yet
// fixed it. "whitehat remediate -env <folder> -apply -only env-acl" fixes it.
func FolderWarning(ctx context.Context, run Runner, env string) string {
	if !Supported || env == "" {
		return ""
	}
	for _, c := range Controls {
		if c.ID != "env-acl" || !c.here() {
			continue
		}
		if r := check(ctx, run, c, env); r.State == "bad" {
			return "WARNING: other people can change " + env + " (" + r.Detail + ").\n" +
				"This run uses administrator rights and trusts the charter and findings in that folder.\n" +
				"To fix it: whitehat remediate -env " + wording.Arg(env) + " -apply -only env-acl\n"
		}
	}
	return ""
}
