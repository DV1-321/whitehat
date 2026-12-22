package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/fix"
	"whitehat/internal/health"
	"whitehat/internal/isolate"
	"whitehat/internal/startup"
	"whitehat/internal/watch"
	"whitehat/internal/winps"
	"whitehat/internal/wording"
	"whitehat/scripts"
)

// "whitehat tasks -register" makes whitehat start with the computer. On
// Windows it runs the script the program carries
// (scripts/Schedule-Reports.ps1), so nobody needs the zip of the release, a
// path or a switch for it, and registers the same tasks that script registers
// with -AutoRemediate -Watch -Agent. On Linux and macOS it sets up the same
// jobs under systemd or launchd (internal/startup). Either way they start the
// installed program, and the rest is worked out: the environment folder and
// the model the tasks name now, and this computer's name in the charter.
//
// On Windows the tasks run as the person who approved the Windows prompt.
// Where that is another account than the one that asked, nothing is
// registered: whitehat would then look after that account's folder, not this
// person's. On Linux and macOS it is root who registers them, for the person
// who asked (owner.go).

// What registering asks of the computer; a test puts its own here.
var (
	whoami = func() string {
		if u, err := user.Current(); err == nil {
			return u.Username
		}
		return ""
	}
	elevateSelf    = isolate.Elevate
	scheduleScript = scripts.ScheduleReports
	// runSchedule runs the script with switches, and shows what it says.
	runSchedule = func(ctx context.Context, w io.Writer, switches string, env ...string) error {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		// The script comes over standard input and the paths through the
		// environment, never in the text of the command.
		cmd := exec.CommandContext(ctx, winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command",
			winps.Prefix+"$ErrorActionPreference = 'Stop'; $s = [scriptblock]::Create([Console]::In.ReadToEnd()); & $s "+switches)
		cmd.Env = append(winps.Env(os.Environ()), env...)
		cmd.Stdin = strings.NewReader(scheduleScript)
		cmd.Stdout, cmd.Stderr = w, w
		cmd.WaitDelay = 10 * time.Second
		return cmd.Run()
	}
	// registerJobs and removeJobs are the same on Linux and macOS.
	registerJobs = func(ctx context.Context, w io.Writer, p startup.Plan) error {
		if err := p.Check(thisOS); err != nil {
			return err
		}
		s, err := startup.Here()
		if errors.Is(err, startup.ErrNone) {
			return fmt.Errorf("%w. To have it run all the same, add these lines to root's crontab (crontab -e):\n%s", err, crontab(p))
		}
		if err != nil {
			return err
		}
		return s.Register(ctx, w, p)
	}
	removeJobs = func(ctx context.Context, w io.Writer) error {
		s, err := startup.Here()
		if err != nil {
			return err
		}
		return s.Remove(ctx, w)
	}
	watchWord = 30 * time.Second // how long the live watch may take to report in
)

// crontab is what starts the two parts that matter most where nothing else
// can.
func crontab(p startup.Plan) string {
	out := ""
	for _, j := range p.Jobs() {
		when := map[string]string{startup.Watch: "@reboot", startup.Alone: "5 * * * *"}[j.Name]
		if when != "" {
			out += "  " + when + " " + p.Exe + " " + strings.ReplaceAll(startup.Line(j.Args), "%", `\%`) + " >/dev/null 2>&1\n"
		}
	}
	return out
}

// Names the script takes; anything else does not reach it.
var (
	modelRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$`)
	taskHostRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
)

// asAdmin starts this command again with administrator rights when it runs
// without: behind the Windows prompt, or through sudo on Linux and macOS.
// again reports that it did.
func asAdmin(args []string) (again bool, err error) {
	if elevated() {
		return false, nil
	}
	exe, err := selfExe()
	if err != nil {
		return false, err
	}
	if thisOS != "windows" {
		// In this terminal there is no window of its own to keep open.
		args = slices.DeleteFunc(args, func(a string) bool { return a == "-pause" })
		fmt.Println("This needs root's rights; sudo may ask for your password now.")
		return true, withSudo(exe, args)
	}
	fmt.Println("Windows asks for administrator rights now. Approve it: a window shows what is done.")
	return true, elevateSelf(exe, args)
}

// registerTasks is "whitehat tasks -register". env and model are what the
// person named, "" for neither; asker is the account that asked.
func registerTasks(ctx context.Context, w io.Writer, env, model, asker string, now time.Time) error {
	exe, unix := installedCopy(), thisOS != "windows"
	var who account
	var err error
	switch me := whoami(); {
	case exe == "" && unix:
		return fmt.Errorf("whitehat is not installed on this computer, or others than root can change %s. Install it first, from the folder of the release: sudo ./whitehat install", installPath())
	case exe == "":
		return errors.New("whitehat is not installed on this computer, or others than administrators can change its folder. Run the setup program first: the tasks start the installed copy")
	case unix:
		if who, err = forWhom(asker); err != nil {
			return err
		}
	case asker != "" && !strings.EqualFold(asker, me):
		return fmt.Errorf("the Windows prompt was approved by %s, and %s asked. whitehat's tasks run as one account and look after its folder, so nothing was registered. Sign in as an account with administrator rights, the one you use whitehat with, and press the button there", me, asker)
	}
	tasks, err := listTasks(ctx)
	if err != nil {
		return fmt.Errorf("the tasks that are there now could not be read: %w", err)
	}
	had, hadModel, hadHost := health.Set(tasks, exe)
	if env, err = tasksEnv(env, had, who); err != nil {
		return err
	}
	if unix {
		// The jobs of root follow no link a person made, so the folder is
		// named by where it really is.
		if env, err = filepath.EvalSymlinks(env); err != nil {
			return err
		}
	}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return fmt.Errorf("the charter in %s cannot be used, and every task would stop at it: %w", env, err)
	}
	if model == "" {
		model = hadModel
	}
	if own := os.Getenv("WHITEHAT_MODEL"); model == "" && modelRe.MatchString(own) {
		model = own // the person's own choice, as the page takes it
	}
	if model != "" && !modelRe.MatchString(model) {
		return fmt.Errorf("%q is not a model's name as \"ollama list\" shows it", model)
	}
	host := fix.LocalHost(env, c, now)
	if _, listed := c.Host(hadHost); host == "" && listed {
		host = hadHost
	}
	if !taskHostRe.MatchString(host) {
		return fmt.Errorf("the charter in %s does not name this computer, so the live watch could not start. Add a row for it to the Hosts table, then do this again", env)
	}
	if unix {
		return registerUnix(ctx, w, startup.Plan{Exe: exe, Env: env, Host: host, Model: model, User: who.Name, Home: who.Home}, now)
	}
	switches := "-EnvDir $env:WHITEHAT_TASKS_ENV -Whitehat $env:WHITEHAT_TASKS_EXE -HostName $env:WHITEHAT_TASKS_HOST -AutoRemediate -Watch -Agent"
	vars := []string{"WHITEHAT_TASKS_ENV=" + env, "WHITEHAT_TASKS_EXE=" + exe, "WHITEHAT_TASKS_HOST=" + host}
	if model != "" {
		switches += " -Model $env:WHITEHAT_TASKS_MODEL"
		vars = append(vars, "WHITEHAT_TASKS_MODEL="+model)
	}
	if err := runSchedule(ctx, w, switches, vars...); err != nil {
		return fmt.Errorf("the tasks were not all registered (%v); what is above says why", err)
	}
	tasks, err = listTasks(ctx)
	if err != nil {
		return fmt.Errorf("the tasks were registered, but could not be read afterwards: %w", err)
	}
	if _, from := health.WatchFromStart(tasks); !from {
		return errors.New("the tasks were registered, but Windows does not list the live watch as one that starts with the computer. Run: whitehat tasks")
	}
	fmt.Fprintf(w, `
whitehat now starts with this computer.
  From the moment it is switched on, before anyone signs in: the live watch,
  and the hourly look at protections, updates and whitehat itself.
  While you are signed in: the agent's round, the check for news about
  attacks, and the reports.
What it may do by itself is what your charter says: %s
To stop all of this: whitehat tasks -remove
`, filepath.Join(env, "CHARTER.md"))
	return nil
}

// registerUnix is the last part of it on Linux and macOS.
func registerUnix(ctx context.Context, w io.Writer, p startup.Plan, now time.Time) error {
	if err := registerJobs(ctx, w, p); err != nil {
		return err
	}
	tasks, err := listTasks(ctx)
	if err != nil {
		return fmt.Errorf("the jobs were registered, but could not be read afterwards: %w", err)
	}
	if _, from := health.WatchFromStart(tasks); !from {
		return errors.New("the jobs were registered, but the system does not list the live watch as one that starts with the computer. Run: whitehat tasks")
	}
	fmt.Fprintf(w, `
whitehat now starts with this computer, from the moment it is switched on.
  With root's rights: the live watch, and the hourly look at protections,
  updates and whitehat itself.
  As %s: the agent's round, the check for news about attacks, and the
  reports.
What it may do by itself is what your charter says: %s
To stop all of this: sudo %s tasks -remove
`, p.User, filepath.Join(p.Env, "CHARTER.md"), p.Exe)
	// The watch writes its first word a few seconds after it starts.
	if !waitFor(ctx, watchWord, func() bool {
		st, ok := watch.LoadStatus(p.Env)
		return ok && !st.Started.Before(now.Truncate(time.Second))
	}) {
		fmt.Fprintln(w, "The live watch has not reported in yet. If it still has not in a few minutes, \"whitehat tasks\" says how it ended, and this shows what it said:\n  "+watchSaid())
	}
	return nil
}

// watchSaid is the command that shows what the live watch printed.
func watchSaid() string {
	if thisOS == "darwin" {
		return "sudo " + installPath() + " watch -once -env <your environment folder>"
	}
	return "journalctl -u whitehat-live-watch -n 20"
}

// tasksEnv is the environment folder to register the tasks for: the one that
// was named, the one the tasks have now, the person's own choice, or their
// own folder, which is made when it is not there yet. who is that person on
// Linux and macOS, where root asks for them.
func tasksEnv(named, had string, who account) (string, error) {
	for _, env := range []string{named, had, chosenEnv()} {
		if env == "" {
			continue
		}
		env, err := filepath.Abs(env)
		if err != nil {
			return "", err
		}
		if blankCharter(env) {
			if env == had && named == "" {
				continue // the folder the tasks were made for is gone
			}
			return "", fmt.Errorf("there is no charter in %s. To start an environment there: whitehat init -env %s", wording.Arg(env), wording.Arg(env))
		}
		return env, nil
	}
	env := filepath.Join(who.Home, "whitehat")
	if who.Home == "" {
		var err error
		if env, err = homeEnv(); err != nil {
			return "", err
		}
	}
	if blankCharter(env) {
		if _, err := writeStarter(env); err != nil {
			return "", err
		}
		fmt.Printf("Your environment folder was made: %s\n", env)
	}
	return env, nil
}

// removeTasks is "whitehat tasks -remove".
func removeTasks(ctx context.Context, w io.Writer) error {
	if thisOS != "windows" {
		if err := removeJobs(ctx, w); err != nil {
			return err
		}
	} else if err := runSchedule(ctx, w, "-Remove"); err != nil {
		return fmt.Errorf("not every task was removed (%v); what is above says why", err)
	}
	fmt.Fprintln(w, "The program, your environment folder and its reports stay as they are. To have whitehat start with this computer again: whitehat tasks -register")
	return nil
}
