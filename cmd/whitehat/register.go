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
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/fix"
	"whitehat/internal/health"
	"whitehat/internal/isolate"
	"whitehat/internal/winps"
	"whitehat/scripts"
)

// "whitehat tasks -register" makes whitehat start with the computer: it runs
// the script the program carries (scripts/Schedule-Reports.ps1), so nobody
// needs the zip of the release, a path or a switch for it. It registers the
// same tasks that script registers with -AutoRemediate -Watch -Agent, for the
// installed program, and works out the rest: the environment folder and the
// model the tasks name now, and this computer's name in the charter.
//
// The tasks run as the person who approved the Windows prompt. Where that is
// another account than the one that asked, nothing is registered: whitehat
// would then look after that account's folder, not this person's.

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
)

// Names the script takes; anything else does not reach it.
var (
	modelRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$`)
	taskHostRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
)

// asAdmin starts this command again behind the Windows prompt when it runs
// without administrator rights; again reports that it did.
func asAdmin(args []string) (again bool, err error) {
	if thisOS != "windows" {
		return false, errors.New("whitehat registers scheduled tasks on Windows only. On Linux, cron or a systemd timer can start: whitehat agent")
	}
	if elevated() {
		return false, nil
	}
	exe, err := selfExe()
	if err != nil {
		return false, err
	}
	fmt.Println("Windows asks for administrator rights now. Approve it: a window shows what is done.")
	return true, elevateSelf(exe, args)
}

// registerTasks is "whitehat tasks -register". env and model are what the
// person named, "" for neither; asker is the account that asked.
func registerTasks(ctx context.Context, w io.Writer, env, model, asker string, now time.Time) error {
	exe := installedCopy()
	if exe == "" {
		return errors.New("whitehat is not installed on this computer, or others than administrators can change its folder. Run the setup program first: the tasks start the installed copy")
	}
	if me := whoami(); asker != "" && !strings.EqualFold(asker, me) {
		return fmt.Errorf("the Windows prompt was approved by %s, and %s asked. whitehat's tasks run as one account and look after its folder, so nothing was registered. Sign in as an account with administrator rights, the one you use whitehat with, and press the button there", me, asker)
	}
	tasks, err := listTasks(ctx)
	if err != nil {
		return fmt.Errorf("the tasks that are there now could not be read: %w", err)
	}
	had, hadModel, hadHost := health.Set(tasks, exe)
	if env, err = tasksEnv(env, had); err != nil {
		return err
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

// tasksEnv is the environment folder to register the tasks for: the one that
// was named, the one the tasks have now, the person's own choice, or their
// own folder, which is made when it is not there yet.
func tasksEnv(named, had string) (string, error) {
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
			return "", fmt.Errorf("there is no charter in %s. To start an environment there: whitehat init -env %s", env, env)
		}
		return env, nil
	}
	env, err := homeEnv()
	if err != nil {
		return "", err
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
	if err := runSchedule(ctx, w, "-Remove"); err != nil {
		return fmt.Errorf("not every task was removed (%v); what is above says why", err)
	}
	fmt.Fprintln(w, "The program, your environment folder and its reports stay as they are. To have whitehat start with this computer again: whitehat tasks -register")
	return nil
}
