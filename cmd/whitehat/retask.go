package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"runtime"
	"strings"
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

// retaskKey is the name the last try for a task is noted under.
func retaskKey(task string) string { return task + " (registered again)" }

// retask registers again those of whitehat's own tasks that it can put right
// (see above), and returns a step for each. Without administrator rights only
// the tasks that run without them are touched; the hourly task, which has
// them, does the others. The same task is not tried again within six hours.
func retask(ctx context.Context, dir string, tasks []health.Task, problems []health.Problem, elevated, dry bool, now time.Time) []agent.Step {
	want := installedCopy()
	if want == "" || thisOS != "windows" {
		return nil
	}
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
	var steps []agent.Step
	for _, t := range tasks {
		because, ok := why[t.Name]
		if !ok || (!elevated && strings.EqualFold(t.Level, "Highest")) || !agent.ReviveDue(dir, retaskKey(t.Name), now) {
			continue
		}
		program, arguments, ok := t.Reform(want, dir)
		if !ok {
			continue
		}
		if dry {
			fmt.Printf("would: register its own task %q again for the installed whitehat, because %s\n", t.Name, because)
			continue
		}
		fmt.Fprintf(os.Stderr, "whitehat: registering its own task %q again for the installed whitehat, because %s\n", t.Name, because)
		s := agent.Step{ID: "retask", Why: because, OK: true, Note: t.Name}
		if err := setTask(ctx, t.Name, program, arguments); err != nil {
			s.OK, s.Note = false, t.Name+": "+feeds.Clean(llm.Clip(err.Error(), 160))
			fmt.Fprintln(os.Stderr, "whitehat: the task was not registered again:", s.Note)
		}
		if err := agent.NoteRevived(dir, retaskKey(t.Name), now); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat: could not note that it registered the task again:", err)
		}
		steps = append(steps, s)
	}
	return steps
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
