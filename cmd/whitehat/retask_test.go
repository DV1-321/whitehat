package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"whitehat/internal/health"
)

func TestRetask(t *testing.T) {
	env := t.TempDir()
	const want, old = `C:\Program Files\whitehat\whitehat.exe`, `C:\old\whitehat.exe`
	defer func(o func() string, s string) { installedCopy, thisOS = o, s }(installedCopy, thisOS)
	installedCopy, thisOS = func() string { return want }, "windows"
	type set struct{ name, program, arguments string }
	var sets []set
	fail := false
	defer func(o func(context.Context, string, string, string) error) { setTask = o }(setTask)
	setTask = func(_ context.Context, name, program, arguments string) error {
		sets = append(sets, set{name, program, arguments})
		if fail {
			return errors.New("access is denied")
		}
		return nil
	}
	ps := `-NoProfile -NonInteractive -WindowStyle Hidden -Command "`
	round := health.Task{Name: health.RoundTask, State: "Ready", Level: "Limited", Program: "powershell.exe",
		Arguments: ps + `& '` + old + `' agent -popup -env '` + env + `'"`}
	alone := health.Task{Name: health.AloneTask, State: "Ready", Level: "Highest", Program: old,
		Arguments: `remediate -apply -auto -env "` + env + `"`}
	edited := health.Task{Name: "whitehat weekly report", State: "Ready", Level: "Limited", Program: "powershell.exe",
		Arguments: ps + `& '` + old + `' report -period weekly -env '` + env + `' -pdf; calc.exe"`}
	tasks := []health.Task{round, alone, edited}
	problems := []health.Problem{{Task: round.Name, Code: "other-copy"}, {Task: alone.Name, Code: "missing"}, {Task: edited.Name, Code: "other-copy"}}
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	// Nothing wrong, a dry run, and a task that only failed: nothing is set.
	retask(ctx, env, tasks, nil, true, false, now)
	retask(ctx, env, tasks, problems, true, true, now)
	retask(ctx, env, tasks, []health.Problem{{Task: round.Name, Code: "failed"}}, true, false, now)
	if len(sets) != 0 {
		t.Fatalf("set %v when nothing was to be set", sets)
	}
	// No installed copy to point the tasks at.
	installedCopy = func() string { return "" }
	if retask(ctx, env, tasks, problems, true, false, now); len(sets) != 0 {
		t.Fatalf("set %v with no installed whitehat", sets)
	}
	installedCopy = func() string { return want }

	// Without administrator rights: only the task that runs without them, and
	// never the one whose command is not whitehat's own.
	steps := retask(ctx, env, tasks, problems, false, false, now)
	if len(steps) != 1 || !steps[0].OK || len(sets) != 1 || sets[0].name != round.Name ||
		sets[0].program != "powershell.exe" || sets[0].arguments != ps+`& '`+want+`' agent -popup -env '`+env+`'"` {
		t.Fatalf("as you: steps %v, set %v", steps, sets)
	}
	// With them, the other one; the round's is not tried again within six hours.
	sets = nil
	steps = retask(ctx, env, tasks, problems, true, false, now.Add(time.Hour))
	if len(steps) != 1 || len(sets) != 1 || sets[0].name != alone.Name || sets[0].program != want || sets[0].arguments != alone.Arguments {
		t.Fatalf("elevated: steps %v, set %v", steps, sets)
	}
	// A failure is said, and tried again only after six hours.
	sets, fail = nil, true
	if steps = retask(ctx, env, tasks, problems, true, false, now.Add(2*time.Hour)); len(steps) != 0 {
		t.Fatalf("tried again too soon: %v", sets)
	}
	steps = retask(ctx, env, tasks, problems, true, false, now.Add(8*time.Hour))
	if len(steps) != 2 || steps[0].OK || steps[1].OK {
		t.Fatalf("after six hours: steps %v, set %v", steps, sets)
	}
}
