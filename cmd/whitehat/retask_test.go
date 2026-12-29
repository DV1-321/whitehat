package main

import (
	"context"
	"errors"
	"strings"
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
	// never the one whose command is not whitehat's own. It starts PowerShell
	// so that no window opens.
	hp, ha := health.NoWindow(ps + `& '` + want + `' agent -popup -env '` + env + `'"`)
	steps := retask(ctx, env, tasks, problems, false, false, now)
	if len(steps) != 1 || !steps[0].OK || len(sets) != 1 || sets[0].name != round.Name ||
		sets[0].program != hp || sets[0].arguments != ha {
		t.Fatalf("as you: steps %v, set %v", steps, sets)
	}
	// Not again within six hours without them.
	sets = nil
	if steps = retask(ctx, env, tasks, problems, false, false, now.Add(30*time.Minute)); len(steps) != 0 || len(sets) != 0 {
		t.Fatalf("as you, again too soon: steps %v, set %v", steps, sets)
	}
	// With them, the other one, and the round's too while it is still wrong:
	// a try without the rights, which Windows refuses for a task an
	// administrator registered, does not keep the hourly task from it.
	steps = retask(ctx, env, tasks, problems, true, false, now.Add(time.Hour))
	if len(steps) != 2 || len(sets) != 2 || sets[0].name != round.Name || sets[0].program != hp ||
		sets[1].name != alone.Name || sets[1].program != want || sets[1].arguments != alone.Arguments {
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

func TestRetaskOnBattery(t *testing.T) {
	env := t.TempDir()
	const want = `C:\Program Files\whitehat\whitehat.exe`
	defer func(o func() string, s string) { installedCopy, thisOS = o, s }(installedCopy, thisOS)
	installedCopy, thisOS = func() string { return want }, "windows"
	var set []string
	defer func(o func(context.Context, string) error) { setBattery = o }(setBattery)
	setBattery = func(_ context.Context, name string) error {
		set = append(set, name)
		return nil
	}
	defer func(o func(context.Context, string, string, string) error) { setTask = o }(setTask)
	setTask = func(context.Context, string, string, string) error {
		t.Fatal("a task's command was changed for a problem with battery")
		return nil
	}
	ps := `-NoProfile -NonInteractive -WindowStyle Hidden -Command "`
	hp, ha := health.NoWindow(ps + `& '` + want + `' agent -popup -env '` + env + `'"`)
	round := health.Task{Name: health.RoundTask, State: "Ready", Level: "Limited", Program: hp, Arguments: ha, Battery: true}
	edited := health.Task{Name: "whitehat weekly report", State: "Ready", Level: "Limited", Program: "powershell.exe",
		Arguments: ps + `& '` + want + `' report -period weekly -env '` + env + `' -pdf; calc.exe"`, Battery: true}
	tasks := []health.Task{round, edited}
	problems := health.Judge(tasks, want, func(string) string { return "" }, func(string) bool { return true })
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	// The round, without administrator rights, or in a dry run: nothing.
	if steps := retask(ctx, env, tasks, problems, false, false, now); len(steps) != 0 || len(set) != 0 {
		t.Fatalf("without administrator rights: steps %v, set %v", steps, set)
	}
	if steps := retask(ctx, env, tasks, problems, true, true, now); len(steps) != 0 || len(set) != 0 {
		t.Fatalf("dry run: steps %v, set %v", steps, set)
	}
	// The hourly task: only the task whose command is whitehat's own, once.
	steps := retask(ctx, env, tasks, problems, true, false, now)
	if len(steps) != 1 || steps[0].ID != "battery" || !steps[0].OK || steps[0].Note != round.Name || len(set) != 1 || set[0] != round.Name {
		t.Fatalf("hourly: steps %v, set %v (problems %v)", steps, set, problems)
	}
	if !strings.Contains(steps[0].Did(), "battery") {
		t.Fatalf("the step reads %q", steps[0].Did())
	}
	if steps = retask(ctx, env, tasks, problems, true, false, now.Add(time.Hour)); len(steps) != 0 {
		t.Fatalf("tried again within six hours: %v", steps)
	}
}
