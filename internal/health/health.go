// Package health looks at whitehat itself: do the scheduled tasks that start
// it run the installed copy, and did they end well?
//
// It exists because of a quiet failure. A computer's tasks kept pointing at an
// old folder after an upgrade. The old program could not read the newer
// charter, so the agent's round, acting alone and, after a restart, the live
// watch all ended with an error in a hidden window, for days, and nothing
// said so. Everything whitehat tells its owner came from those very tasks.
//
// So the tasks are read from outside them: by doctor, by the setup program
// after an install, by the agent's round, and (through a table in the
// inventory) by the whitehat of another computer of the same owner.
//
// It reads the task list of this computer and files in the environment
// folder. It changes nothing and starts nothing.
package health

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/feeds"
	"whitehat/internal/remediate"
	"whitehat/internal/startup"
	"whitehat/internal/watch"
	"whitehat/internal/winps"
	"whitehat/internal/wording"
)

// Task is one of whitehat's scheduled tasks, as Windows lists it. On Linux
// and macOS it is one of whitehat's jobs under systemd or launchd, put in the
// same words (internal/startup).
type Task struct {
	Name      string `json:"name"`
	State     string `json:"state"` // Ready, Running, Disabled, Queued
	Program   string `json:"program"`
	Arguments string `json:"arguments"`
	User      string `json:"user"`   // the account it runs as, as the task names it
	Level     string `json:"level"`  // Highest: with administrator rights; Limited
	Result    int64  `json:"result"` // of the last run
	Last      string `json:"last"`   // when it last ran, RFC 3339; "" never
	Logon     string `json:"logon"`  // Interactive: only while that account is signed in; S4U: whether or not
	Boot      bool   `json:"boot"`   // it starts when the computer does
	// Windows only: this computer has a battery, and the task does not start
	// while it runs on it (Windows' default for a new task).
	Battery bool `json:"battery"`
	// Windows only: how many things the task starts, one after the other.
	// Program and Arguments are the first; whitehat's own tasks have one. 0
	// when the list does not say.
	Actions int `json:"actions"`

	// Linux and macOS only.
	Ended string `json:"-"` // how the last run ended when that was not with a code of its own
	Runs  int    `json:"-"` // how often it ran since the computer started: a Mac says that, not when
}

// Ran reports whether the task is known to have run.
func (t Task) Ran() bool { return t.Last != "" || t.Runs > 0 }

// FromStart reports whether the task runs from the moment the computer is
// switched on, also before anyone signs in.
func (t Task) FromStart() bool {
	return t.Boot && strings.EqualFold(t.Logon, "S4U") && !strings.EqualFold(t.State, "Disabled")
}

// WatchFromStart reports whether the live watch has a task here, and whether
// that task starts it with the computer.
func WatchFromStart(tasks []Task) (there, fromStart bool) {
	for _, t := range tasks {
		if t.Name == WatchTask && t.Exe() != "" {
			return true, t.FromStart()
		}
	}
	return false, false
}

// envIn and modelIn are the environment folder and the model a command of
// whitehat's scripts names.
var (
	envIn   = regexp.MustCompile(`(?i)\s-env\s+(?:'([^']+)'|"([^"]+)")`)
	modelIn = regexp.MustCompile(`\s-model '([A-Za-z0-9][A-Za-z0-9._:/-]{0,99})'`)
)

// Set is what whitehat's tasks on this computer were registered with: the
// environment folder, the model of the agent's round and this computer's name
// in the charter. A part the tasks do not name is "". Only tasks that start
// want are asked.
func Set(tasks []Task, want string) (env, model, host string) {
	for _, name := range []string{WatchTask, AloneTask, RoundTask, NewsTask} {
		for _, t := range tasks {
			if t.Name != name || !samePath(t.Exe(), want) {
				continue
			}
			if m := envIn.FindStringSubmatch(t.Arguments); m != nil && env == "" {
				env = m[1]
				if m[2] != "" { // a trailing backslash is doubled in double quotes (Format-Arg)
					if env = m[2]; strings.HasSuffix(env, `\\`) {
						env = env[:len(env)-1]
					}
				}
			}
			if m := modelIn.FindStringSubmatch(t.Arguments); m != nil && model == "" {
				model = m[1]
			}
			if m := hostIn.FindStringSubmatch(t.Arguments); m != nil && host == "" {
				host = m[1]
			}
		}
	}
	return env, model, host
}

// The tasks are named by scripts/Schedule-*.ps1, all beginning "whitehat ".
// A task held back on battery is said only where there is a battery.
const readTasks = `$bat = [bool]@(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue).Count; ` +
	`$t = @(Get-ScheduledTask -TaskName 'whitehat *' -ErrorAction SilentlyContinue | ForEach-Object { ` +
	`$i = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue; $a = @($_.Actions)[0]; ` +
	`[pscustomobject]@{ name = "$($_.TaskName)"; state = "$($_.State)"; program = "$($a.Execute)"; arguments = "$($a.Arguments)"; user = "$($_.Principal.UserId)"; level = "$($_.Principal.RunLevel)"; ` +
	`logon = "$($_.Principal.LogonType)"; boot = [bool]@($_.Triggers | ForEach-Object { "$($_.CimClass.CimClassName)" } | Where-Object { $_ -eq 'MSFT_TaskBootTrigger' }).Count; ` +
	`battery = ($bat -and [bool]$_.Settings.DisallowStartIfOnBatteries); actions = @($_.Actions).Count; ` +
	`result = if ($i) { [int64]$i.LastTaskResult } else { 0 }; ` +
	`last = if ($i -and $i.LastRunTime -and $i.LastRunTime.Year -gt 2000) { $i.LastRunTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' } } }); ` +
	`if ($t.Count -eq 0) { '[]' } else { ConvertTo-Json -Compress -InputObject $t }`

// ReadTasks lists whitehat's scheduled tasks on this computer, or on Linux
// and macOS its jobs under systemd or launchd. Where neither is, the list is
// empty.
func ReadTasks(ctx context.Context) ([]Task, error) {
	if runtime.GOOS != "windows" {
		s, err := startup.Here()
		if err != nil {
			return nil, nil // nothing here starts anything of whitehat
		}
		jobs, err := s.Tasks(ctx)
		return fromJobs(jobs), err
	}
	out, err := remediate.Local(ctx, readTasks, "")
	if err != nil {
		return nil, err
	}
	return parseTasks(out)
}

// fromJobs puts the jobs of Linux and macOS in the words of Windows' tasks:
// root is "Highest", and every one of them runs whether or not anyone is
// signed in.
func fromJobs(jobs []startup.Task) []Task {
	var out []Task
	for _, j := range jobs {
		t := Task{Name: j.Name, State: j.State, Program: j.Program, Arguments: j.Arguments, User: j.User, Level: "Limited",
			Result: j.Result, Last: j.Last, Logon: "S4U", Boot: j.Boot, Ended: j.Ended, Runs: j.Runs}
		if j.User == "" {
			t.User, t.Level = "root", "Highest"
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func parseTasks(out string) ([]Task, error) {
	last := ""
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			last = l
		}
	}
	var tasks []Task
	if last == "" {
		return nil, nil
	}
	if err := json.Unmarshal([]byte(last), &tasks); err != nil {
		return nil, fmt.Errorf("the task list could not be read: %v", err)
	}
	sort.Slice(tasks, func(i, j int) bool { return tasks[i].Name < tasks[j].Name })
	return tasks, nil
}

var exeIn = regexp.MustCompile(`(?i)&\s*'([^']*whitehat[^'\\/]*\.exe)'`)

// headless is how the live watch was started without a window, in the
// person's session, by tasks registered before 0.3.65: through Windows'
// console host, with --headless and then whitehat's path. Such a task goes on
// working; registered again it starts whitehat itself, with the computer.
var headless = regexp.MustCompile(`(?i)^\s*--headless\s+(?:"([^"]+)"|([^\s"]+))`)

// base is the name after the last separator of a Windows path, read on any
// platform.
func base(p string) string {
	p = strings.Trim(p, `"`)
	return p[strings.LastIndexAny(p, `\/`)+1:]
}

// whitehatName is a program file named as whitehat's are: whitehat.exe, or a
// build's whitehat-windows-amd64.exe; the same names exeIn takes.
var whitehatName = regexp.MustCompile(`(?i)^[^\\/"]*whitehat[^\\/"]*\.exe$`)

// unixName is whitehat's program on Linux and macOS, with its whole path:
// whitehat, or a build's whitehat-linux-amd64.
var unixName = regexp.MustCompile(`^/(?:[^"]*/)?whitehat(?:-[a-z0-9]+-[a-z0-9]+)?$`)

// consoleHost reports whether p is Windows' own console host, in Windows'
// own folder: the only one a task with administrator rights may start
// whitehat through.
func consoleHost(p string) bool {
	p = strings.ToLower(strings.Trim(p, `"`))
	for _, dir := range []string{strings.ToLower(winps.System32()), `c:\windows\system32`, `%systemroot%\system32`, `%windir%\system32`} {
		if dir != "" && p == dir+`\conhost.exe` {
			return true
		}
	}
	return false
}

// How a task starts whitehat (see start).
const (
	viaPowerShell = "powershell" // & '...whitehat.exe' in a PowerShell command
	viaConsole    = "console"    // conhost.exe --headless "...whitehat.exe"
	direct        = "direct"     // whitehat.exe itself
)

// start is the whitehat program the task starts and how, or "", "" when it
// names none in a way this can read.
func (t Task) start() (exe, how string) {
	if m := exeIn.FindStringSubmatch(t.Arguments); m != nil {
		return m[1], viaPowerShell
	}
	if consoleHost(t.Program) {
		if m := headless.FindStringSubmatch(t.Arguments); m != nil {
			if p := m[1] + m[2]; whitehatName.MatchString(base(p)) {
				return p, viaConsole
			}
		}
		return "", ""
	}
	if whitehatName.MatchString(base(t.Program)) || unixName.MatchString(t.Program) {
		return strings.Trim(t.Program, `"`), direct
	}
	return "", ""
}

// Exe is the whitehat program the task starts, or "" when it names none.
func (t Task) Exe() string {
	exe, _ := t.start()
	return exe
}

// viaDotNet reports whether the task starts whitehat with administrator
// rights through PowerShell, a .NET program, whatever program the task names
// first (cmd.exe or a console host can start PowerShell too): .NET loads a
// profiler that the account's own environment names, so a program running
// as the account would run with those rights at the task's next start,
// without a prompt. The scripts of this release start such tasks without
// PowerShell.
func (t Task) viaDotNet() bool {
	_, how := t.start()
	return strings.EqualFold(t.Level, "Highest") && how == viaPowerShell
}

// Pieces of the commands whitehat's own scripts give its tasks
// (scripts/Schedule-Reports.ps1, scripts/Schedule-Collect.ps1 and
// remediate.RegisterUserTask): what whitehat is asked to do, and the
// model and host names as the scripts allow them.
const (
	ownWork  = `(?:remediate -apply -auto -user|assess -popup|report -period (?:daily|weekly|monthly)|agent(?: -news -every 5m)? -popup)`
	ownModel = `(?: -model '[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}')?`
	ownHost  = `(?: -host [a-z0-9][a-z0-9._-]{0,62})?`
)

// trailingSlashes are the backslashes at the end of a path, which the scripts
// double when the path goes in double quotes (Format-Arg).
var trailingSlashes = regexp.MustCompile(`(\\+)$`)

// Own reports whether the task's whole command is one that whitehat's own
// scripts write for the program want and the environment folder env: the
// program named as they name it, and nothing before, after or between
// whitehat's own commands. Such a task runs only that whitehat, for that
// folder. The look-back for an intruder who moves slowly (internal/hunt)
// leaves these tasks out of its signs; any other command, however close,
// is not whitehat's own.
func (t Task) Own(want, env string) bool {
	if want == "" || env == "" || t.Actions > 1 {
		return false
	}
	if strings.HasPrefix(want, "/") {
		return startup.Own(t.Program, t.Arguments, want, env)
	}
	w, e := regexp.QuoteMeta(want), regexp.QuoteMeta(env)
	quoted := regexp.QuoteMeta(trailingSlashes.ReplaceAllString(env, `$1$1`))
	one := `& '` + w + `' ` + ownWork + ` -env '` + e + `'(?: -pdf)?` + ownModel
	ps := `-NoProfile -NonInteractive -WindowStyle Hidden -Command "(?:` + one + `(?:; ` + one + `)*|if \(\(Get-Date\)\.Day -eq 1\) \{ ` + one + ` \})"`
	var pattern string
	switch program := strings.Trim(t.Program, `"`); {
	case strings.EqualFold(program, "powershell.exe"):
		pattern = ps
	case consoleHost(program):
		// The watch of an older release, or PowerShell started without a
		// window (NoWindow).
		pattern = `--headless (?:"` + w + `" watch -popup -env "` + quoted + `"` + ownHost + `|powershell\.exe ` + ps + `)`
	case samePath(program, want):
		pattern = `(?:remediate -apply -auto -env "` + quoted + `"|(?:collect -scheduled|watch -popup) -env "` + quoted + `"` + ownHost + `)`
	default:
		return false
	}
	return regexp.MustCompile(`(?i)^` + pattern + `$`).MatchString(t.Arguments)
}

// noWindow is what comes before PowerShell's own arguments in a task that
// starts PowerShell through Windows' console host.
const noWindow = "--headless powershell.exe "

// NoWindow is how a task that runs in the person's session starts PowerShell
// with the arguments ps: through Windows' own console host with --headless.
// Started by the task itself, PowerShell opens a console window before its
// -WindowStyle Hidden takes it away again, and the person sees a blank window
// come and go each time the task starts. Where Windows' folder is not known
// (not on Windows), PowerShell is named as before.
func NoWindow(ps string) (program, arguments string) {
	if sys := winps.System32(); sys != "" {
		return sys + `\conhost.exe`, noWindow + ps
	}
	return "powershell.exe", ps
}

// opensWindow reports whether the task starts PowerShell itself in the
// person's session (see NoWindow).
func (t Task) opensWindow() bool {
	return !strings.EqualFold(t.Level, "Highest") && strings.EqualFold(strings.Trim(t.Program, `"`), "powershell.exe")
}

// ownExe is the program a PowerShell command of whitehat's scripts starts;
// hostIn the host name such a command carries.
var (
	ownExe = regexp.MustCompile(`& '[^']*' `)
	hostIn = regexp.MustCompile(` -host ([a-z0-9][a-z0-9._-]{0,62})(?:"|\s|$)`)
)

// Reform is the command the task should have to start the program want for
// the environment folder env: the one whitehat's own scripts would write, with
// what the task is asked to do kept. ok is false when the task's command is
// not one of whitehat's own for that folder with only the program differing,
// or starting through PowerShell with administrator rights; such a task is
// for its owner to look at.
//
// Nothing of the old command goes into the new one unread: the result is
// checked against Own, which allows whitehat's own words, the two paths, and
// a model or host name of a narrow shape.
func (t Task) Reform(want, env string) (program, arguments string, ok bool) {
	if want == "" || env == "" || strings.ContainsAny(want+env, "'\"\r\n‘’‚‛“”„") {
		return "", "", false
	}
	quoted := `"` + trailingSlashes.ReplaceAllString(env, `$1$1`) + `"`
	_, how := t.start()
	switch high := strings.EqualFold(t.Level, "Highest"); {
	case how == viaPowerShell && !high:
		program, arguments = NoWindow(strings.TrimPrefix(ownExe.ReplaceAllLiteralString(t.Arguments, "& '"+want+"' "), noWindow))
	case how == viaPowerShell:
		// With administrator rights the task starts whitehat itself, as the
		// scripts of this release register it: by the task's fixed name.
		if !strings.Contains(strings.ToLower(t.Arguments), strings.ToLower(" -env '"+env+"'")) {
			return "", "", false
		}
		switch t.Name {
		case AloneTask:
			program, arguments = want, "remediate -apply -auto -env "+quoted
		case WatchTask:
			// Only the command is changed, and the task still runs in the
			// person's session: the console host keeps it without a window.
			sys := winps.System32()
			if sys == "" {
				return "", "", false
			}
			program, arguments = sys+`\conhost.exe`, `--headless "`+want+`" watch -popup -env `+quoted
			if m := hostIn.FindStringSubmatch(t.Arguments); m != nil {
				arguments += " -host " + m[1]
			}
		default:
			return "", "", false
		}
	case how == viaConsole:
		program, arguments = strings.Trim(t.Program, `"`), headless.ReplaceAllLiteralString(t.Arguments, `--headless "`+want+`"`)
	case how == direct:
		program, arguments = want, t.Arguments
	default:
		return "", "", false
	}
	if !(Task{Program: program, Arguments: arguments}).Own(want, env) {
		return "", "", false
	}
	return program, arguments, true
}

// fine are results of a last run that are not a failure: done, the scheduler's
// own "ready", "running", "disabled", "has not run", "stopped by a person",
// ended by a sign-out or a shutdown, and "refused": what the scheduler
// records when a repeating task was due while its last start still ran (the
// threat news task does this every five minutes by design).
var fine = map[int64]bool{0: true, 267008: true, 267009: true, 267010: true, 267011: true, 267014: true, 3221225786: true, 1073807364: true, 2147946720: true}

// Fine reports whether the result of a task's last run is not a failure.
func Fine(result int64) bool { return fine[result] }

// Problem is one thing wrong with a task.
type Problem struct {
	Task string
	// Code: other-copy (starts another whitehat than the installed one),
	// missing (the program it names is not there), unsafe (a person without
	// administrator rights could replace the program), disabled, failed,
	// unreadable (runs with administrator rights and starts no whitehat this
	// can read), foreign (the same without administrator rights),
	// more-actions (it starts whitehat and then something else);
	// weak, the task still runs: via-powershell, battery (not on battery).
	Code   string
	Detail string
}

// Text says it in words.
func (p Problem) Text() string {
	task := "\"" + clean(p.Task, 60) + "\""
	d := clean(p.Detail, 200)
	switch p.Code {
	case "other-copy":
		return task + " starts another copy of whitehat than the installed one: " + d
	case "missing":
		return task + " starts a program that is not there: " + d
	case "unsafe":
		return task + " starts whitehat from a place that is not safe: " + d
	case "disabled":
		return task + " is disabled, so it never runs"
	case "via-powershell":
		return task + stillRuns + "starts whitehat with administrator rights through PowerShell, which loads a .NET profiler that any program running as your account can name; register the task again"
	case "battery":
		return task + stillRuns + "not while this computer runs on battery, so it is skipped for as long as the computer is unplugged; register the task again"
	case "unreadable":
		return task + " runs with administrator rights and starts something whitehat cannot read as one of its own (" + d + "); register it again with the scripts of the release, or remove it if you did not make it"
	case "foreign":
		return task + " starts no whitehat program (" + d + "), so what it should do here does not happen; register it again with the scripts of the release, or remove it if you did not make it"
	case "more-actions":
		return task + " was changed: " + d + ". Open Task Scheduler and look at the task's Actions; register the task again to put it back, or remove it if you did not make it"
	case "failed":
		return task + " ended with an error: " + d
	}
	return task + ": " + d
}

// stillRuns marks a problem of a task that runs as it should, but should be
// registered again (see Weak).
const stillRuns = " still runs, but "

// Weak reports whether every one of lines (Local, Remote) is about a task
// that still runs and should only be registered again: nothing that should
// run by itself is missing, so it is not urgent.
func Weak(lines []string) bool {
	for _, l := range lines {
		if !strings.Contains(l, stillRuns) {
			return false
		}
	}
	return len(lines) > 0
}

// throughPowerShell is in what a via-powershell problem says, in this
// version's words and in an older one's detail alike.
const throughPowerShell = "with administrator rights through PowerShell"

// Escalates reports whether one of lines is about a task that a program
// running as the person could use to gain administrator rights (one that
// starts whitehat with them through PowerShell). A task held back on battery
// is not.
func Escalates(lines []string) bool {
	for _, l := range lines {
		if strings.Contains(l, throughPowerShell) {
			return true
		}
	}
	return false
}

// Weak reports whether the problem is one of a task that still runs.
func (p Problem) Weak() bool { return p.Code == "via-powershell" || p.Code == "battery" }

func clean(s string, max int) string {
	s = strings.Join(strings.Fields(feeds.Clean(s)), " ")
	if len(s) > max {
		s = wording.Cut(s, max)
	}
	return s
}

// Fix is what puts the tasks right.
var Fix = fixFor(runtime.GOOS)

func fixFor(goos string) string {
	if goos != "windows" {
		return "press \"Start with this computer\" on whitehat's page, or run \"sudo " + installedUnix + " tasks -register\": that sets every one of them up again for the installed whitehat, with the folder and the model they name now"
	}
	return fixWindows
}

const fixWindows = "press \"Start with this computer\" on whitehat's page (Windows asks once), or run \"whitehat tasks -register\": that registers every task again for the installed whitehat, with the folder and the model the tasks name now. Only a daily collection has a script of its own: scripts\\Schedule-Collect.ps1 (in the zip of the release), from a PowerShell window opened as administrator, with the switches you used before"

// Installed is where the setup program puts whitehat on Windows: under
// Program Files as the computer's registry names it, never as the account's
// environment does, which any program running as the account can set (see
// winps). On Linux and macOS "whitehat install" puts it in /opt/whitehat.
func Installed() string {
	if runtime.GOOS != "windows" {
		return installedUnix
	}
	root := winps.ProgramFiles()
	if root == "" {
		return ""
	}
	return filepath.Join(root, "whitehat", "whitehat.exe")
}

// installedUnix is the installed whitehat on Linux and macOS.
const installedUnix = "/opt/whitehat/whitehat"

// Want is the program the tasks should start: the installed copy when there
// is one, else the copy that is asking (self).
func Want(self string) string {
	if p := Installed(); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return self
}

func samePath(a, b string) bool {
	if strings.HasPrefix(a, "/") { // Linux and macOS: a capital may be another file
		return filepath.Clean(a) == filepath.Clean(b)
	}
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

// userTaskEnv is the environment folder the task "whitehat updates as you"
// was made for, as remediate.RegisterUserTask and Schedule-Reports.ps1 write
// it.
var userTaskEnv = regexp.MustCompile(`(?i)'\s+remediate\s+-apply\s+-auto\s+-user\s+-env\s+'([^']*)'`)

// UserTask says what is wrong with the task "whitehat updates as you" of the
// account user for the environment folder env, which should start want: ""
// when nothing is. Registering it again puts it right only when again is
// true: not for a task the owner disabled, nor for one of another account,
// which would be taken from that account.
func UserTask(tasks []Task, want, env, user string) (problem string, again bool) {
	for _, t := range tasks {
		if t.Name != remediate.UserTaskName {
			continue
		}
		m := userTaskEnv.FindStringSubmatch(t.Arguments)
		switch {
		case t.User != "" && user != "" && !strings.EqualFold(account(t.User), account(user)):
			return "runs as another account (" + clean(t.User, 60) + "); whitehat does not take it from that account", false
		case strings.EqualFold(t.State, "Disabled"):
			return "is disabled in Task Scheduler. Enable it there, or untick scoop and npm", false
		case t.Exe() == "" || (want != "" && !samePath(t.Exe(), want)):
			return "starts another program than " + clean(want, 200), true
		case m == nil || !samePath(m[1], env):
			return "was made for another environment folder than " + clean(env, 200), true
		}
		return "", false
	}
	return "is not there", true
}

// account is an account name without its computer or domain.
func account(s string) string { return s[strings.LastIndex(s, `\`)+1:] }

// Judge says what is wrong with the tasks. want is the program they should
// start; unsafe says why a program's place is not safe, or "" (nil: not
// asked); exists says whether a file is there (nil: os.Stat).
func Judge(tasks []Task, want string, unsafe func(string) string, exists func(string) bool) []Problem {
	if exists == nil {
		exists = func(p string) bool { _, err := os.Stat(p); return err == nil }
	}
	var out []Problem
	for _, t := range tasks {
		exe := t.Exe()
		if exe == "" {
			// Not a task that starts whitehat in a way this can read. One with
			// administrator rights is said, so that nothing runs with them
			// under whitehat's name unlooked at. One of the names whitehat itself
			// registers is said too, with or without them: what whitehat should
			// do there does not happen. Another task called whitehat something
			// without them is someone else's.
			switch {
			case strings.EqualFold(t.Level, "Highest"):
				out = append(out, Problem{t.Name, "unreadable", strings.TrimSpace(t.Program + " " + t.Arguments)})
			case ownName(t.Name):
				out = append(out, Problem{t.Name, "foreign", strings.TrimSpace(t.Program + " " + t.Arguments)})
			}
			continue
		}
		switch {
		case strings.EqualFold(t.State, "Disabled"):
			out = append(out, Problem{t.Name, "disabled", ""})
			continue
		case !exists(exe):
			out = append(out, Problem{t.Name, "missing", exe})
			continue
		case want != "" && !samePath(exe, want):
			out = append(out, Problem{t.Name, "other-copy", exe + " (installed: " + want + "). An upgrade does not reach that copy"})
		case unsafe != nil && unsafe(exe) != "":
			out = append(out, Problem{t.Name, "unsafe", exe + ": " + unsafe(exe)})
		case t.viaDotNet():
			// The detail is for a whitehat older than this code, which shows
			// a problem it does not know as the task's name and its detail.
			out = append(out, Problem{t.Name, "via-powershell", "it still runs, but starts with administrator rights through PowerShell; register it again"})
		}
		if t.Actions > 1 {
			// Whitehat's scripts give a task one thing to start. A second
			// one runs with the task's rights under whitehat's name; the
			// detail says so by itself, for an older whitehat on another
			// computer that does not know the code.
			out = append(out, Problem{t.Name, "more-actions", "it starts whitehat and then " + things(t.Actions-1) + " that whitehat's own scripts never add"})
		}
		if t.Battery {
			// The detail, too, is for an older whitehat (see above).
			out = append(out, Problem{t.Name, "battery", "it still runs, but not while this computer runs on battery; register it again"})
		}
		if !Fine(t.Result) && t.Ran() {
			at, how := "", "with code "+strconv.FormatInt(t.Result, 10)
			if t.Last != "" {
				at = ", at " + t.Last + ","
			}
			if t.Ended != "" {
				how = "early (" + t.Ended + ")"
			}
			out = append(out, Problem{t.Name, "failed", "its last run" + at + " ended " + how})
		}
	}
	return out
}

func things(n int) string {
	if n == 1 {
		return "1 more program"
	}
	return strconv.Itoa(n) + " more programs"
}

// ownName reports whether name is that of a task whitehat itself registers.
func ownName(name string) bool {
	for _, n := range []string{startup.Watch, startup.Alone, startup.Round, startup.News, startup.Daily, startup.Weekly, startup.Monthly, remediate.UserTaskName} {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// Table is the inventory table that carries this computer's own state of
// whitehat to the owner's other computers, like the record of acting alone.
const Table = "whitehat_self"

const stamp = time.RFC3339

// Rows builds that table: the version, each task with its problems, and when
// the agent's round and the live watch of this environment folder last ran.
// A task whose whole command is one whitehat's scripts write for want and env
// (Own) has "own" 1. tasks may be nil (not Windows, or the list could not be
// read).
func Rows(env, version, want string, tasks []Task, problems []Problem) []map[string]string {
	rows := []map[string]string{{"kind": "version", "value": version}}
	for _, t := range tasks {
		if t.Exe() != "" {
			row := map[string]string{"kind": "task", "task": t.Name}
			if t.Own(want, env) {
				row["own"] = "1"
			}
			rows = append(rows, row)
		}
	}
	for _, p := range problems {
		rows = append(rows, map[string]string{"kind": "problem", "task": p.Task, "code": p.Code, "detail": clean(p.Detail, 200)})
	}
	if r, ok := agent.Last(env); ok {
		rows = append(rows, map[string]string{"kind": "round", "at": r.At.UTC().Format(stamp)})
	}
	if st, ok := watch.LoadStatus(env); ok && !st.Once {
		rows = append(rows, map[string]string{"kind": "watch", "at": st.At.UTC().Format(stamp), "version": st.Version})
	}
	return rows
}

// Names of the tasks whose silence is told apart (scripts/Schedule-Reports.ps1
// on Windows, internal/startup on Linux and macOS).
const (
	RoundTask = startup.Round
	NewsTask  = startup.News
	WatchTask = startup.Watch
	AloneTask = startup.Alone
)

// Startable says whether a round may start that task of whitehat's again by
// itself: the owner registered it and did not disable it, it is not running,
// its whole command is one whitehat's own scripts write for the program want
// and the folder env (Own), and nothing is wrong with what it starts. "" when
// it may; otherwise why not, in a word.
func Startable(t Task, want, env string, problems []Problem) string {
	switch {
	case strings.EqualFold(t.State, "Disabled"):
		return "disabled"
	case !strings.EqualFold(t.State, "Ready"):
		return "not idle"
	case !t.Own(want, env):
		return "not whitehat's own command"
	}
	for _, p := range problems {
		if p.Task == t.Name && p.Code != "failed" && !p.Weak() {
			return p.Code
		}
	}
	return ""
}

// Repair is a task that self-repair gives a new command: the command, and why.
type Repair struct {
	Task, Why, Program, Arguments string
}

// Repairs lists the tasks that self-repair registers again for the installed
// program want and the folder env: those of whitehat's own that start another
// copy of whitehat, a copy that is gone, or whitehat with administrator rights
// through PowerShell, and those that start PowerShell in a way that opens a
// window. Each gets the command whitehat's own scripts would give it (Reform). Without administrator rights (elevated false) only the tasks
// that run without them are listed. A task the owner disabled, and one whose
// command is not whitehat's own with only the program differing, are left for
// the owner.
func Repairs(tasks []Task, problems []Problem, want, env string, elevated bool) []Repair {
	why := map[string]string{}
	for _, p := range problems {
		switch p.Code {
		case "other-copy":
			why[p.Task] = "it started another copy of whitehat than the installed one"
		case "missing":
			why[p.Task] = "it started a program that is not there"
		case "via-powershell":
			why[p.Task] = "it started whitehat with administrator rights through PowerShell"
		}
	}
	var out []Repair
	for _, t := range tasks {
		because, ok := why[t.Name]
		if !ok && t.opensWindow() && !strings.EqualFold(t.State, "Disabled") && t.Own(want, env) {
			because, ok = "it opened a window each time it started", true
		}
		if !ok || !elevated && strings.EqualFold(t.Level, "Highest") {
			continue
		}
		program, arguments, own := t.Reform(want, env)
		if own && (program != strings.Trim(t.Program, `"`) || arguments != t.Arguments) {
			out = append(out, Repair{Task: t.Name, Why: because, Program: program, Arguments: arguments})
		}
	}
	return out
}

// Limits for a silence. The round runs every hour and the watch every minute;
// a computer that sleeps runs neither, so these are generous.
const (
	RoundQuiet = 26 * time.Hour
	WatchQuiet = 2 * time.Hour
)

// Remote is what another computer's table says, read at asOf (the time its
// inventory was collected, when its whitehat wrote the table).
func Remote(rows []map[string]string, asOf time.Time) []string {
	var lines []string
	has := map[string]bool{}
	var round, watched time.Time
	sawRound, sawWatch := false, false
	for _, r := range rows {
		switch r["kind"] {
		case "task":
			has[r["task"]] = true
		case "problem":
			lines = append(lines, Problem{Task: r["task"], Code: r["code"], Detail: r["detail"]}.Text())
		case "round":
			round, _ = time.Parse(stamp, r["at"])
			sawRound = true
		case "watch":
			watched, _ = time.Parse(stamp, r["at"])
			sawWatch = true
		}
	}
	if has[RoundTask] && (!sawRound || asOf.Sub(round) > RoundQuiet) {
		if sawRound && !round.IsZero() {
			lines = append(lines, "the agent's round has a task there, but its last round was at "+round.UTC().Format("2006-01-02 15:04 UTC")+", more than a day before")
		} else {
			lines = append(lines, "the agent's round has a task there, but no round is recorded")
		}
	}
	if has[WatchTask] && (!sawWatch || asOf.Sub(watched) > WatchQuiet) {
		if sawWatch && !watched.IsZero() {
			lines = append(lines, "the live watch has a task there, but its last check was at "+watched.UTC().Format("2006-01-02 15:04 UTC"))
		} else {
			lines = append(lines, "the live watch has a task there, but no check is recorded")
		}
	}
	if len(lines) > 12 {
		lines = append(lines[:12], fmt.Sprintf("and %d more", len(lines)-12))
	}
	return lines
}

// Silent says that the agent's round has a task on this computer and has not
// run for more than a day, or never. The task list alone does not show that:
// a task that starts and ends at once with code 0 looks well.
func Silent(env string, tasks []Task, now time.Time) []string {
	has := false
	for _, t := range tasks {
		if t.Name == RoundTask && t.Exe() != "" && !strings.EqualFold(t.State, "Disabled") {
			has = true
		}
	}
	if !has {
		return nil
	}
	r, ok := agent.Last(env)
	switch {
	case !ok:
		return []string{"the agent's round has a task here, but no round is recorded in this folder"}
	case now.Sub(r.At) > RoundQuiet:
		return []string{"the agent's round has a task here, but its last round was at " + r.At.UTC().Format("2006-01-02 15:04 UTC") + ", more than a day ago"}
	}
	return nil
}

// Local is the same for this computer, from the task list read just now:
// each problem in words, and a live watch that still runs an older whitehat.
func Local(env, version string, problems []Problem, now time.Time) []string {
	var lines []string
	for _, p := range problems {
		lines = append(lines, p.Text())
	}
	if st, ok := watch.LoadStatus(env); ok && !st.Once && st.Running(now) && st.Version != "" && version != "" && st.Version != version {
		lines = append(lines, "the live watch that is running is whitehat "+clean(st.Version, 20)+", and this is "+version+": it was not started again after the upgrade")
	}
	return lines
}
