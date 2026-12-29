package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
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
// this computer, which program each starts and how its last run ended. With
// -register it registers them, with -remove it removes them (register.go).
func cmdTasks(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tasks", flag.ExitOnError)
	quiet := fs.Bool("quiet", false, "print only what is wrong, and nothing when all is well (the setup program uses this)")
	register := fs.Bool("register", false, "have whitehat start with this computer: register its tasks for the installed copy, or register them again (asks for administrator rights)")
	remove := fs.Bool("remove", false, "remove whitehat's tasks, so that nothing of it starts by itself (asks for administrator rights)")
	env := fs.String("env", "", "with -register: environment folder (without it: the one the tasks name now, else the folder in WHITEHAT_ENV, else \"whitehat\" in your home folder, made on first use)")
	model := fs.String("model", "", "with -register: the local model for the agent's round (without it: the one the tasks name now, if any)")
	asker := fs.String("for", "", "used by whitehat itself: the account that asked for this")
	pause := fs.Bool("pause", false, "wait for Enter before exiting (used when started from the button page)")
	parse(fs, args)
	if *register || *remove {
		if *register && *remove {
			return errors.New("-register or -remove, not both")
		}
		more := []string{"tasks", "-remove", "-pause"}
		if *register {
			more = []string{"tasks", "-register", "-pause", "-for", whoami()}
			if *env != "" {
				abs, err := filepath.Abs(*env)
				if err != nil {
					return err
				}
				more = append(more, "-env", abs)
			}
			if *model != "" {
				more = append(more, "-model", *model)
			}
		}
		again, err := asAdmin(more)
		if err != nil || again {
			return err
		}
		if *remove {
			if err = removeTasks(ctx, os.Stdout); err == nil && thisOS != "windows" {
				removeNotice() // it starts by itself too
			}
		} else if err = registerTasks(ctx, os.Stdout, *env, *model, *asker, time.Now().UTC()); err == nil && thisOS != "windows" {
			if _, nerr := putNotice(installPath()); nerr != nil {
				fmt.Fprintln(os.Stderr, "whitehat: the notice at sign-in was not put in place:", nerr)
			}
		}
		if *pause {
			if err != nil {
				fmt.Fprintln(os.Stderr, "\nwhitehat:", err)
				err = nil
			}
			fmt.Print("\nPress Enter to close this window.")
			bufio.NewReader(os.Stdin).ReadString('\n')
		}
		return err
	}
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
			fmt.Println("To have it start with this computer: whitehat tasks -register")
			return nil
		}
		for _, t := range tasks {
			last := "has not run yet"
			if thisOS != "windows" { // the system forgets it when it starts
				last = "has not run since power-on"
			}
			switch {
			case t.Last != "" && strings.EqualFold(t.State, "running"):
				// What Windows calls the last result of a task that runs
				// is of a start it turned away, not of this run.
				last = "started " + taskWhen(t.Last)
			case t.Last != "":
				last = "last run " + taskWhen(t.Last) + ", " + taskEnded(t.Result)
			case t.Runs > 0:
				last = fmt.Sprintf("ran %d times since power-on, the last time %s", t.Runs, taskEnded(t.Result))
			}
			exe := t.Exe()
			if exe == "" {
				exe = "(no whitehat program named)"
			}
			fmt.Printf("%s: %s; %s\n  starts %s\n", t.Name, strings.ToLower(t.State), last, exe)
		}
		fmt.Println()
		switch there, from := health.WatchFromStart(tasks); {
		case from:
			fmt.Println("The live watch starts when this computer is switched on, before anyone signs in.")
		case there:
			fmt.Println("The live watch starts only when you sign in. To have it start when this computer is switched on: whitehat tasks -register")
		default:
			fmt.Println("The live watch does not start by itself. To have it start when this computer is switched on: whitehat tasks -register")
		}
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
	if silent && !*quiet {
		return errFound
	}
	return nil
}

// taskWhen is a task's last run in this computer's own time: the system
// reports it in UTC, which nobody reads at a glance.
func taskWhen(stamp string) string {
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return stamp
	}
	return t.Local().Format("2006-01-02 15:04")
}

// taskEnded says in words how a task's last run ended. Windows answers
// 267009 for a task that is running now.
func taskEnded(result int64) string {
	switch result {
	case 0:
		return "it ended well"
	case 267009:
		return "it is running now"
	}
	return fmt.Sprintf("it ended with an error (result %d)", result)
}
