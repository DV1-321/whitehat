package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"whitehat/internal/collect"
	"whitehat/internal/health"
)

// listTasks reads the task list; a test puts its own here.
var listTasks = health.ReadTasks

// selfTasks reads whitehat's own scheduled tasks on this computer and says
// what is wrong with them (internal/health). It reads; it changes nothing.
func selfTasks(ctx context.Context) ([]health.Task, []health.Problem, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	tasks, err := listTasks(ctx)
	if err != nil {
		return nil, nil, err
	}
	self, _ := os.Executable()
	return tasks, health.Judge(tasks, health.Want(self), collect.BinaryProblem, nil), nil
}

// cmdTasks is "whitehat tasks": the scheduled tasks that start whitehat on
// this computer, which program each starts and how its last run ended.
func cmdTasks(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tasks", flag.ExitOnError)
	quiet := fs.Bool("quiet", false, "print only what is wrong, and nothing when all is well (the setup program uses this)")
	fs.Parse(args)
	tasks, problems, err := selfTasks(ctx)
	if err != nil {
		if *quiet {
			return nil
		}
		return err
	}
	if !*quiet {
		if len(tasks) == 0 {
			fmt.Println("No scheduled task of whitehat is registered on this computer, so nothing runs by itself here.")
			fmt.Println("To register them: scripts\\Schedule-Reports.ps1 (in the zip of the release), from an elevated PowerShell.")
			return nil
		}
		for _, t := range tasks {
			last := "has not run yet"
			if t.Last != "" {
				last = "last run " + t.Last + ", result " + fmt.Sprint(t.Result)
			}
			exe := t.Exe()
			if exe == "" {
				exe = "(no whitehat program named)"
			}
			fmt.Printf("%s: %s; %s\n  starts %s\n", t.Name, strings.ToLower(t.State), last, exe)
		}
		fmt.Println()
	}
	if len(problems) == 0 {
		if !*quiet {
			fmt.Println("Every task starts the installed whitehat, and none ended with an error. Nothing was changed.")
		}
		return nil
	}
	fmt.Println("whitehat's scheduled tasks on this computer are not as they should be:")
	silent := false
	for _, p := range problems {
		fmt.Println("  - " + p.Text())
		silent = silent || !p.Weak()
	}
	if silent {
		fmt.Println("Until that is put right, part of what whitehat does by itself here does not happen, and it cannot tell you.")
	}
	fmt.Println("To fix: " + health.Fix + ".")
	return nil
}
