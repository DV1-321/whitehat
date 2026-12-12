package remediate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// A targeted fix acts on one named thing a finding pointed at: a service, a
// scheduled task or a startup entry that runs from a folder any user can
// write to. It differs from a Control in one way: the name comes from a
// finding, and so from data a host reported. That data is not trusted, so:
//   - the name must match the kind's pattern before anything runs;
//   - it reaches the command in an environment variable, never as text of the
//     command itself;
//   - the command is still compiled in, and it looks at the computer itself:
//     it only acts when the named thing exists there AND runs from such a
//     folder. A false or forged finding that names something else (the
//     antivirus service, say) gets the answer "skip" and nothing is changed;
//   - a fix only disables. It deletes nothing, and Undo puts it back.

// Kind is one sort of targeted fix.
type Kind struct {
	ID    string
	Title string // with %s for the target
	Does  string // what the fix changes, in plain words
	Valid *regexp.Regexp
	Check string // prints ok, bad:<detail> or skip:<reason>; changes nothing
	Fix   string // may print "was:<state>", which Undo is given back
	Undo  func(was string) string
}

// loose matches a program path in a folder any user can write to. It is the
// PowerShell twin of assess.UserFolderService and assess.RunsFromTemp.
const loose = `'(?i)\\(appdata|temp|tmp|downloads)\\|\\users\\public\\|%(temp|tmp|appdata|localappdata)%'`

const (
	findService = `$n = $env:WHITEHAT_TARGET; $s = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -eq $n -or $_.DisplayName -eq $n }); `
	findTask    = `$n = $env:WHITEHAT_TARGET; $t = @(Get-ScheduledTask | Where-Object { ($_.TaskPath + $_.TaskName) -eq $n }); `
	// A startup entry is a value under a Run key. Windows (Task Manager,
	// Settings) disables one by writing a marker under StartupApproved, and
	// leaves the entry itself in place; this does the same.
	findStartup = `$k, $v = $env:WHITEHAT_TARGET -split '\|', 2; $run = 'Registry::' + $k; ` +
		`$ap = 'Registry::' + ($k -replace '(?i)\\CurrentVersion\\Run$', '\CurrentVersion\Explorer\StartupApproved\Run'); ` +
		`$p = Get-ItemProperty -LiteralPath $run -Name $v -ErrorAction SilentlyContinue; $cmd = if ($p) { "$($p.$v)" } else { '' }; ` +
		`$a = Get-ItemProperty -LiteralPath $ap -Name $v -ErrorAction SilentlyContinue; $b = if ($a) { $a.$v } else { $null }; $off = [bool]($b -and ($b[0] -band 1)); `
	markStartup = `if (-not (Test-Path -LiteralPath $ap)) { New-Item -Path $ap -Force | Out-Null }; Set-ItemProperty -LiteralPath $ap -Name $v -Type Binary -Value ([byte[]](%d,0,0,0,0,0,0,0,0,0,0,0))`
)

// The sign-in notice whitehat sets. The words are fixed here; a person who
// wants other words sets them by hand (Local Security Policy).
const (
	NoticeTitle = "Private system"
	NoticeText  = "Private system. Authorised use only. Activity is logged."
	findNotice  = `$k = ` + uacKey + `; $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue; $now = if ($p -and "$($p.legalnoticetext)" -match '[\p{L}\p{N}]') { "$($p.legalnoticetext)".Trim() } else { '' }; `
	setNotice   = `Set-ItemProperty -LiteralPath $k -Name legalnoticecaption -Value '%s'; Set-ItemProperty -LiteralPath $k -Name legalnoticetext -Value '%s'`
)

// serviceStart maps what Windows reports as a service's start mode to the
// fixed command that restores it. Only these two can be restored.
var serviceStart = map[string]string{"Auto": "Automatic", "Manual": "Manual"}

// Kinds is the whole list of targeted fixes (Windows; see Supported).
var Kinds = []Kind{
	{
		ID: "service-disable", Title: "Disable the service %s",
		Does:  "sets the service's start type to Disabled and stops it. The program file is left where it is.",
		Valid: regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._$()+-]{0,99}$`),
		Check: findService + `if ($s.Count -ne 1) { 'skip:there is no single service of that name on this computer' } ` +
			`elseif ($s[0].StartMode -eq 'Disabled') { 'ok' } ` +
			`elseif ($s[0].PathName -notmatch ` + loose + `) { 'skip:it does not run from a temporary or per-user folder (' + $s[0].PathName + '), so whitehat leaves it alone' } ` +
			`else { 'bad:start type ' + $s[0].StartMode + ', runs ' + $s[0].PathName }`,
		Fix: findService + `if ($s.Count -ne 1 -or $s[0].PathName -notmatch ` + loose + `) { throw 'the service is not as the check saw it' }; ` +
			`'was:' + $s[0].StartMode; Set-Service -Name $s[0].Name -StartupType Disabled; Stop-Service -Name $s[0].Name -Force -ErrorAction SilentlyContinue`,
		Undo: func(was string) string {
			mode, ok := serviceStart[was]
			if !ok {
				return ""
			}
			return findService + `if ($s.Count -ne 1) { throw 'there is no single service of that name' }; Set-Service -Name $s[0].Name -StartupType ` + mode
		},
	},
	{
		ID: "task-disable", Title: "Disable the scheduled task %s",
		Does:  "disables the scheduled task, as Task Scheduler's Disable does. The task and its program are left in place.",
		Valid: regexp.MustCompile(`^\\[A-Za-z0-9 ._{}()\\-]{1,200}$`),
		Check: findTask + `if ($t.Count -ne 1) { 'skip:there is no scheduled task of that name on this computer' } ` +
			`elseif ("$($t[0].State)" -eq 'Disabled') { 'ok' } ` +
			`else { $x = (@($t[0].Actions | ForEach-Object { "$($_.Execute) $($_.WorkingDirectory)" }) -join '; '); ` +
			`if ($x -notmatch ` + loose + `) { 'skip:it does not run from a temporary or per-user folder (' + $x + '), so whitehat leaves it alone' } else { 'bad:enabled, runs ' + $x } }`,
		Fix: findTask + `if ($t.Count -ne 1) { throw 'the task is not as the check saw it' }; $t[0] | Disable-ScheduledTask | Out-Null`,
		Undo: func(string) string {
			return findTask + `if ($t.Count -ne 1) { throw 'there is no scheduled task of that name' }; $t[0] | Enable-ScheduledTask | Out-Null`
		},
	},
	{
		ID: "startup-disable", Title: "Disable the startup entry %s",
		Does:  "marks the startup entry as disabled, as Task Manager's Startup apps does. The entry and its program are left in place.",
		Valid: regexp.MustCompile(`(?i)^HKEY_(USERS\\S-1-[0-9-]{1,80}|LOCAL_MACHINE)\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\|[A-Za-z0-9][A-Za-z0-9 ._{}()+-]{0,99}$`),
		Check: findStartup + `if (-not $cmd) { 'skip:there is no startup entry of that name on this computer' } elseif ($off) { 'ok' } ` +
			`elseif ($cmd -notmatch ` + loose + `) { 'skip:it does not run from a temporary or per-user folder (' + $cmd + '), so whitehat leaves it alone' } else { 'bad:enabled, runs ' + $cmd }`,
		Fix:  findStartup + `if (-not $cmd -or $cmd -notmatch ` + loose + `) { throw 'the startup entry is not as the check saw it' }; ` + fmt.Sprintf(markStartup, 3),
		Undo: func(string) string { return findStartup + fmt.Sprintf(markStartup, 2) },
	},
	{
		// Not about a named thing: the only target is "default", the words
		// above. It never replaces a notice that is already there, and Undo
		// only clears the one whitehat set.
		ID: "signin-notice", Title: "Show a warning notice before sign-in (%s wording)",
		Does: "sets the notice Windows shows before sign-in to the title \"" + NoticeTitle + "\" and the text \"" + NoticeText +
			"\". From then on everyone who signs in at this computer must press OK on it first.",
		Valid: regexp.MustCompile(`^default$`),
		Check: findNotice + `if ($now) { 'ok' } else { 'bad:no notice is shown before sign-in' }`,
		Fix:   findNotice + `if ($now) { throw 'a notice is already set; whitehat does not replace it' }; ` + fmt.Sprintf(setNotice, NoticeTitle, NoticeText),
		Undo: func(string) string {
			return findNotice + `if ($now -ne '` + NoticeText + `') { throw 'the notice is not the one whitehat set; change it by hand' }; ` + fmt.Sprintf(setNotice, "", "")
		},
	},
}

// KindByID returns one kind of targeted fix.
func KindByID(id string) (Kind, bool) {
	for _, k := range Kinds {
		if k.ID == id {
			return k, true
		}
	}
	return Kind{}, false
}

// Ongoing reports whether a fix is one that installs what makers keep
// publishing (Control.Repeats), offered for only part of a finding (partial):
// winget for the programs a finding names. Such a finding stays after the fix
// for what the fix cannot do, so its being there again says nothing against
// the fix, and an owner's "expected" on it is about what is left, not a
// reason to stop the updates.
func Ongoing(kind, target string, partial bool) bool {
	if kind != "control" || !partial {
		return false
	}
	for _, c := range Controls {
		if c.ID == target {
			return c.Repeats
		}
	}
	return false
}

// Describe says what a fix would do, for the confirmation a person reads. It
// is an error when whitehat has no such fix or the target does not look as
// that kind's targets must.
func Describe(kind, target string) (title, does string, err error) {
	if kind == "control" {
		for _, c := range Controls {
			if c.ID == target && !c.NeedsTarget && c.OS == "" {
				return c.Title, "runs: " + c.Fix, nil
			}
		}
		return "", "", fmt.Errorf("whitehat has no protection called %q that it can fix this way", target)
	}
	k, ok := KindByID(kind)
	if !ok {
		return "", "", fmt.Errorf("whitehat has no fix of kind %q", kind)
	}
	if !k.Valid.MatchString(target) {
		return "", "", fmt.Errorf("%q is not a name whitehat will pass to the %s fix", target, kind)
	}
	shown := target
	if i := strings.LastIndex(target, "|"); i >= 0 {
		shown = target[i+1:] + " (" + target[:i] + ")"
	}
	return fmt.Sprintf(k.Title, shown), "It " + k.Does, nil
}

// ApplyOne carries out one fix a finding offered: a control from the
// catalogue or a targeted fix. where names the computer, for the log.
func ApplyOne(ctx context.Context, run Runner, kind, target, where string, opt Options) Result {
	if _, _, err := Describe(kind, target); err != nil {
		return Result{Control: Control{ID: kind}, State: "error", Detail: err.Error()}
	}
	if kind == "control" {
		o := opt
		o.Only, o.Target, o.Where = []string{target}, "", where
		for _, r := range Apply(ctx, run, o) {
			if r.ID == target {
				if r.State == "ok" {
					appendLog(opt.LogDir, logEntry{At: opt.Now, ID: target, Where: where, Action: "fix", Outcome: "already", Mode: opt.Mode})
				}
				return r
			}
		}
		return Result{Control: Control{ID: target}, State: "error", Detail: "the protection was not checked"}
	}
	k, _ := KindByID(kind)
	c := Control{ID: kind, Title: fmt.Sprintf(k.Title, target), Check: k.Check, Fix: k.Fix}
	r := check(ctx, run, c, target)
	if r.State != "bad" {
		if r.State == "ok" {
			// Already as the fix would leave it: worth a line, so the page
			// can stop showing the finding as open (see Settled).
			appendLog(opt.LogDir, logEntry{At: opt.Now, ID: kind, Target: target, Where: where, Action: "fix", Outcome: "already", Mode: opt.Mode})
		}
		return r
	}
	was := r.Detail
	out, err := run(ctx, k.Fix, target)
	prior := ""
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "was:"); ok {
			prior = v
		}
	}
	if err != nil {
		r.State, r.Detail = "failed", was+"; the fix failed: "+oneLine(err.Error())
	} else if again := check(ctx, run, c, target); again.State == "ok" {
		r.State, r.Detail = "fixed", "was: "+was
	} else {
		r.State, r.Detail = "failed", was+"; the fix ran but the check still says: "+again.Detail
	}
	appendLog(opt.LogDir, logEntry{At: opt.Now, ID: kind, Target: target, Where: where, Was: prior, Action: "fix", Outcome: r.State, Detail: r.Detail, Mode: opt.Mode})
	return r
}

// UndoOne reverses the last targeted fix the log shows whitehat made to that
// target on that computer.
func UndoOne(ctx context.Context, run Runner, kind, target, where string, opt Options) error {
	k, ok := KindByID(kind)
	if !ok || !k.Valid.MatchString(target) {
		return fmt.Errorf("whitehat has no fix %s for %q to undo", kind, target)
	}
	e, ok := lastTargeted(opt.LogDir, kind, target, where)
	if !ok {
		return fmt.Errorf("the log in %s does not show that whitehat made that fix on %s, so there is nothing of its own to undo", opt.LogDir, where)
	}
	command := k.Undo(e.Was)
	if command == "" {
		return fmt.Errorf("the log does not say how %q was set before, so whitehat cannot put it back; set it by hand", target)
	}
	_, err := run(ctx, command, target)
	outcome := "undone"
	if err != nil {
		outcome = "undo failed"
	}
	appendLog(opt.LogDir, logEntry{At: opt.Now, ID: kind, Target: target, Where: where, Action: "undo", Outcome: outcome, Mode: opt.Mode})
	return err
}

// Settled reports whether the log shows that one fix of a finding holds on
// that host: the last entry about it, later than since, is a fix that the
// check afterwards confirmed (or that found nothing left to do), and it was
// not undone. since is when the host was last collected: an older entry says
// nothing, because the newer inventory speaks for itself.
func Settled(dir, where, kind, target string, since time.Time) (time.Time, bool) {
	b, err := os.ReadFile(filepath.Join(dir, LogName))
	if err != nil {
		return time.Time{}, false
	}
	id, tg := kind, target
	if kind == "control" {
		id, tg = target, ""
	}
	var at time.Time
	ok := false
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.ID == id && e.Target == tg && (e.Where == where || (e.Action == "undo" && e.Where == "")) {
			at, ok = e.At, e.Action == "fix" && (e.Outcome == "fixed" || e.Outcome == "already") && e.At.After(since)
		}
	}
	return at, ok
}

func lastTargeted(dir, kind, target, where string) (logEntry, bool) {
	b, err := os.ReadFile(filepath.Join(dir, LogName))
	if err != nil {
		return logEntry{}, false
	}
	var last logEntry
	found := false
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.ID == kind && e.Target == target && e.Where == where {
			last, found = e, e.Action == "fix" && e.Outcome == "fixed"
		}
	}
	return last, found
}
