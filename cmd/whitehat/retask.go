package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"runtime"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/agent"
	"whitehat/internal/collect"
	"whitehat/internal/feeds"
	"whitehat/internal/health"
	"whitehat/internal/llm"
	"whitehat/internal/remediate"
	"whitehat/internal/watch"
)

// Where the charter says self_repair: alone, one of whitehat's own scheduled
// tasks that starts another copy of whitehat than the installed one, a copy
// that is gone, or whitehat with administrator rights through PowerShell, is
// given the command the scripts of this release would give it. Only the
// task's command changes: when it runs, as whom and with which rights stay as
// the owner registered them. A task the owner disabled or removed, and one
// whose command is not whitehat's own, are left for the owner.
//
// One of those tasks that Windows holds back while the computer runs on
// battery is set to start and keep running there, as the scripts of this
// release register it. Only those two settings change, and only the hourly
// task with administrator rights changes them.

// b64 is a PowerShell expression for s that cannot end a string or add a
// command, whatever s holds.
func b64(s string) string {
	return "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.StdEncoding.EncodeToString([]byte(s)) + "'))"
}

// setTask gives a scheduled task a new command and changes nothing else of
// it; a test puts its own here.
var setTask = func(ctx context.Context, name, program, arguments string) error {
	out, err := remediate.Local(ctx, "$n = "+b64(name)+"; $p = "+b64(program)+"; $g = "+b64(arguments)+"; "+
		"Set-ScheduledTask -TaskName $n -Action (New-ScheduledTaskAction -Execute $p -Argument $g) -ErrorAction Stop | Out-Null; 'set'", "")
	if err != nil {
		return err
	}
	if lastWord(out) != "set" {
		return fmt.Errorf("the task was not changed: %s", feeds.Clean(llm.Clip(out, 160)))
	}
	return nil
}

// setBattery lets a scheduled task start and keep running while the computer
// runs on battery, and changes nothing else of it; a test puts its own here.
var setBattery = func(ctx context.Context, name string) error {
	out, err := remediate.Local(ctx, "$n = "+b64(name)+"; $s = (Get-ScheduledTask -TaskName $n -ErrorAction Stop).Settings; "+
		"$s.DisallowStartIfOnBatteries = $false; $s.StopIfGoingOnBatteries = $false; "+
		"Set-ScheduledTask -TaskName $n -Settings $s -ErrorAction Stop | Out-Null; 'set'", "")
	if err != nil {
		return err
	}
	if lastWord(out) != "set" {
		return fmt.Errorf("the task was not changed: %s", feeds.Clean(llm.Clip(out, 160)))
	}
	return nil
}

// installedCopy is the installed whitehat the tasks should start, or "" when
// there is none, or it lies where someone without administrator rights could
// replace it; a test puts its own here.
var installedCopy = func() string {
	want := health.Installed()
	if want == "" || collect.BinaryProblem(want) != "" {
		return ""
	}
	// Elsewhere that check lets the account's own files pass, for a copy of
	// one's own; the installed one is root's.
	if runtime.GOOS != "windows" && admindir.Problem(want) != "" {
		return ""
	}
	if _, err := os.Stat(want); err != nil {
		return ""
	}
	return want
}

// retaskKey and batteryKey are the names the last try for a task is noted
// under. A try without administrator rights is noted apart from one with
// them: Windows refuses the first for a task that an administrator
// registered, and that must not keep the hourly task, which has the rights,
// from doing it within the hour.
func retaskKey(task string, elevated bool) string {
	if elevated {
		return task + " (registered again, as administrator)"
	}
	return task + " (registered again)"
}
func batteryKey(task string) string { return task + " (on battery)" }

// onBattery is why a task is set to run on battery.
const onBattery = "Windows held it back while this computer ran on battery"

// retask registers again those of whitehat's own tasks that it can put right
// (see above), and returns a step for each. Without administrator rights only
// the commands of the tasks that run without them are touched; the hourly
// task, which has them, does the others and the settings for battery, and
// those the round was refused. The same task is not tried again with the same
// rights within six hours.
func retask(ctx context.Context, dir string, tasks []health.Task, problems []health.Problem, elevated, dry bool, now time.Time) []agent.Step {
	want := installedCopy()
	if want == "" || thisOS != "windows" {
		return nil
	}
	repairs := map[string]health.Repair{}
	for _, r := range health.Repairs(tasks, problems, want, dir, elevated) {
		repairs[r.Task] = r
	}
	battery := onBatteryTasks(problems)
	var steps []agent.Step
	for _, t := range tasks {
		if _, _, own := t.Reform(want, dir); !own {
			continue // not whitehat's own command: for its owner to look at
		}
		if r, ok := repairs[t.Name]; ok {
			step := agent.Step{ID: "retask", Why: r.Why, Note: t.Name}
			what := fmt.Sprintf("register its own task %q again for the installed whitehat", t.Name)
			if s, done := retaskOne(dir, retaskKey(t.Name, elevated), what, step, dry, now, func() error {
				return setTask(ctx, r.Task, r.Program, r.Arguments)
			}); done {
				steps = append(steps, s)
			}
		}
		if battery[t.Name] && elevated {
			step := agent.Step{ID: "battery", Why: onBattery, Note: t.Name}
			what := fmt.Sprintf("let its own task %q run on battery too", t.Name)
			if s, done := retaskOne(dir, batteryKey(t.Name), what, step, dry, now, func() error {
				return setBattery(ctx, t.Name)
			}); done {
				steps = append(steps, s)
			}
		}
	}
	return steps
}

// onBatteryTasks are the tasks that are to run on battery too. Why a task's
// command is to be put right is health.Repairs', which the drill tries too.
func onBatteryTasks(problems []health.Problem) map[string]bool {
	battery := map[string]bool{}
	for _, p := range problems {
		if p.Code == "battery" {
			battery[p.Task] = true
		}
	}
	return battery
}

// retaskOne makes one change, what, to the task s.Note names with set, unless
// the same change was tried within six hours, and says so; done is false when
// nothing was tried.
func retaskOne(dir, key, what string, s agent.Step, dry bool, now time.Time, set func() error) (agent.Step, bool) {
	if !agent.ReviveDue(dir, key, now) {
		return s, false
	}
	if dry {
		fmt.Printf("would: %s, because %s\n", what, s.Why)
		return s, false
	}
	fmt.Fprintf(os.Stderr, "whitehat: %s, because %s\n", what, s.Why)
	s.OK = true
	if err := set(); err != nil {
		s.OK, s.Note = false, s.Note+": "+feeds.Clean(llm.Clip(err.Error(), 160))
		fmt.Fprintln(os.Stderr, "whitehat: the task was not changed:", s.Note)
	}
	if err := agent.NoteRevived(dir, key, now); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note that it changed the task:", err)
	}
	return s, true
}

// retaskAdmin is the hourly task's part, with administrator rights.
func retaskAdmin(ctx context.Context, dir string, now time.Time) {
	tasks, problems, err := selfTasks(ctx)
	if err != nil {
		return
	}
	if thisOS == "windows" {
		retask(ctx, dir, tasks, problems, true, false, now)
		return
	}
	// On Linux and macOS the jobs all start one fixed program, so none needs
	// another command. But the round, which starts a stopped watch again on
	// Windows, has not the rights for it there: this does it.
	if st, ok := watch.LoadStatus(dir); ok && !st.Once && !st.Running(now) {
		revive(ctx, dir, tasks, problems, agent.State{Now: now, WatchStopped: true}, false, now)
	}
}
