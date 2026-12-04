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
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/feeds"
	"whitehat/internal/safefile"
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
	// Reboot: the fix takes effect after a restart.
	Reboot bool
	// Manual: never applied unattended or as part of "fix everything"; a
	// person must name it, because it can lock someone out.
	Manual bool
	// NeedsTarget: works on the environment folder, so needs -env.
	NeedsTarget bool
	// Safe: whitehat may put this right alone when the charter says
	// auto_actions: safe. Only a control whose fix switches a protection back
	// on is marked: it disables nothing, removes nothing, fetches nothing, and
	// the owner can switch the protection off again.
	Safe bool
	// Also: not on that list, but the owner may add it, one control at a
	// time, by naming it in the charter's auto_actions_also. These four go
	// a step further than switching a protection back on: one fetches
	// signatures from Microsoft, one has Windows Update install the security
	// updates it was offered, two switch off something old that a household
	// might, rarely, still use. Each can be reversed or is harmless to
	// repeat, except an installed update, which only a person can remove.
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
	if m, ok := ctx.Value(minutesKey{}).(int); ok && m > 3 {
		return time.Duration(m) * time.Minute
	}
	return 3 * time.Minute
}

const uacKey = `'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'`
const guest = `Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' }`
const defender = `$s = Get-MpComputerStatus -ErrorAction Stop; if (-not $s.AntivirusEnabled -or ($s.AMRunningMode -and $s.AMRunningMode -ne 'Normal')) { 'skip:Microsoft Defender is not the active antivirus on this computer' } `

// Controls is the whole catalogue (Windows; see Supported).
var Controls = []Control{
	{
		ID: "firewall-on", Title: "Windows Firewall is on for every network type",
		Why:   "With the firewall off, every listening service is reachable from the network it is connected to.",
		Ref:   "CIS Controls v8 4.5 (host firewall on end-user devices)",
		Check: `$off = @(Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object Name); if ($off) { 'bad:off for ' + ($off -join ', ') } else { 'ok' }`,
		Fix:   `Set-NetFirewallProfile -All -Enabled True`,
		Safe:  true,
	},
	{
		ID: "firewall-inbound", Title: "Incoming connections are blocked unless a rule allows them",
		Why:   "With 'allow' as the default, the firewall is on in name only.",
		Ref:   "CIS Controls v8 4.5 (default-deny host firewall)",
		Check: `$a = @(Get-NetFirewallProfile | Where-Object { "$($_.DefaultInboundAction)" -eq 'Allow' } | ForEach-Object Name); if ($a) { 'bad:allowed by default on ' + ($a -join ', ') } else { 'ok' }`,
		Fix:   `Set-NetFirewallProfile -All -DefaultInboundAction Block`,
		Safe:  true,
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
		Also:  true,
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
		Reboot:  true,
		Also:    true,
		Minutes: 50,
		Repeats: true,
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
			`& "$env:SystemRoot\System32\icacls.exe" $t /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*${me}:(OI)(CI)F" "*${own}:(OI)(CI)F" | Out-Null; if ($LASTEXITCODE -ne 0) { throw 'icacls failed' }`,
		Undo:        `& "$env:SystemRoot\System32\icacls.exe" $env:WHITEHAT_TARGET /inheritance:e | Out-Null`,
		Manual:      true,
		NeedsTarget: true,
	},
}

// Result is the outcome for one control.
type Result struct {
	Control
	State  string // ok, bad, skip, error; after a fix: fixed, failed; left: wrong, and left so on purpose
	Detail string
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
	last := ""
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			last = l
		}
	}
	state, detail, _ := strings.Cut(last, ":")
	switch state {
	case "ok", "bad", "skip":
		r.State, r.Detail = state, oneLine(detail)
	default:
		r.State, r.Detail = "error", "unexpected answer: "+oneLine(last)
	}
	return r
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(feeds.Clean(s)), " ")
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

// Check looks at every control and changes nothing.
func Check(ctx context.Context, run Runner, target string) []Result {
	out := make([]Result, 0, len(Controls))
	for _, c := range Controls {
		out = append(out, check(ctx, run, c, target))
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
	// Also: with Alone, the controls marked Also that the charter names
	// (auto_actions_also). A name that is not such a control adds nothing.
	Also []string
}

// Apply checks every control and fixes the ones that are wrong and selected,
// then checks each fixed one again. A control that is fine is left alone.
func Apply(ctx context.Context, run Runner, opt Options) []Result {
	only := map[string]bool{}
	for _, id := range opt.Only {
		only[id] = true
	}
	out := make([]Result, 0, len(Controls))
	for _, c := range Controls {
		if opt.Alone && !c.MayAlone(opt.Also) {
			continue
		}
		r := check(ctx, run, c, opt.Target)
		if why := opt.Leave[c.ID]; opt.Alone && r.State == "bad" && why != "" {
			r.State, r.Detail = "left", r.Detail+"; left as it is: "+why
			out = append(out, r)
			continue
		}
		selected := only[c.ID] || (len(only) == 0 && !c.Manual)
		if r.State != "bad" || !selected {
			if r.State == "bad" && c.Manual {
				r.Detail += " (not fixed: this one must be named with -only " + c.ID + ")"
			}
			out = append(out, r)
			continue
		}
		was := r.Detail
		fctx := ctx
		if c.Minutes > 0 {
			fctx = context.WithValue(ctx, minutesKey{}, c.Minutes)
		}
		// A fix that waits for a restart may answer "skip" afterwards: what
		// it installed is there, and the check has nothing to say until then.
		if _, err := run(fctx, c.Fix, opt.Target); err != nil {
			r.State, r.Detail = "failed", was+"; the fix failed: "+oneLine(err.Error())
		} else if again := check(ctx, run, c, opt.Target); again.State == "ok" || (c.Reboot && again.State == "skip") {
			r.State, r.Detail = "fixed", "was: "+was
			if c.Reboot {
				r.Detail += "; takes effect after a restart"
			}
		} else {
			r.State, r.Detail = "failed", was+"; the fix ran but the check still says: "+again.Detail
		}
		if opt.Alone && r.State == "fixed" && !c.Repeats {
			if before := lastAlone(opt.LogDir, c.ID, opt.Now.Add(-againWithin)); !before.IsZero() {
				r.Detail += "; whitehat had already switched this back on at " + before.UTC().Format("2006-01-02 15:04 UTC") + ", so something keeps switching it off"
			}
		}
		appendLog(opt.LogDir, logEntry{At: opt.Now, ID: c.ID, Where: opt.Where, Action: "fix", Outcome: r.State, Detail: r.Detail, Mode: opt.Mode})
		out = append(out, r)
	}
	return out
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
		if !lastFixed(opt.LogDir, id) {
			return fmt.Errorf("the log in %s does not show that whitehat fixed %s, so there is nothing of its own to undo", opt.LogDir, id)
		}
		_, err := run(ctx, c.Undo, opt.Target)
		outcome := "undone"
		if err != nil {
			outcome = "undo failed"
		}
		appendLog(opt.LogDir, logEntry{At: opt.Now, ID: id, Action: "undo", Outcome: outcome, Mode: opt.Mode, Where: opt.Where})
		return err
	}
	return fmt.Errorf("unknown control %q", id)
}

// LogName is the record of every change, one JSON object per line.
const LogName = "remediation-log.jsonl"

type logEntry struct {
	At      time.Time `json:"at"`
	ID      string    `json:"control"`
	Target  string    `json:"target,omitempty"`  // a targeted fix: the service, task or entry
	Where   string    `json:"host,omitempty"`    // empty: the computer the log is on
	Was     string    `json:"was,omitempty"`     // the earlier setting, for undo
	Command string    `json:"command,omitempty"` // a command that was not compiled in (a model's draft)
	Undo    string    `json:"undo,omitempty"`    // what its author said reverses it
	Action  string    `json:"action"`
	Outcome string    `json:"outcome"`
	Detail  string    `json:"detail,omitempty"`
	Mode    string    `json:"mode"`
}

func appendLog(dir string, e logEntry) {
	if dir == "" {
		return
	}
	os.MkdirAll(dir, 0o750)
	f, err := safefile.Append(filepath.Join(dir, LogName), 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(e)
	f.Write(append(b, '\n'))
}

// LogCommand records a command that did not come from this package's
// catalogue: a model's draft that a person approved (see internal/fix).
func LogCommand(dir string, at time.Time, where, source, command, undo, outcome, detail string) {
	appendLog(dir, logEntry{At: at, ID: source, Where: where, Command: command, Undo: undo, Action: "command", Outcome: outcome, Detail: oneLine(detail), Mode: "asked"})
}

func lastFixed(dir, id string) bool {
	b, err := os.ReadFile(filepath.Join(dir, LogName))
	if err != nil {
		return false
	}
	fixed := false
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.ID == id {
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
		if c.ID != "env-acl" {
			continue
		}
		if r := check(ctx, run, c, env); r.State == "bad" {
			return "WARNING: other people can change " + env + " (" + r.Detail + ").\n" +
				"This run uses administrator rights and trusts the charter and findings in that folder.\n" +
				"To fix it: whitehat remediate -env " + env + " -apply -only env-acl\n"
		}
	}
	return ""
}
