package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/charter"
	"whitehat/internal/health"
	"whitehat/internal/remediate"
)

// cmdAlone is "whitehat alone": the owner says, by name, what whitehat may do
// by itself beyond its safe list, or takes that back. It writes the one row
// auto_actions_also of the charter (charter.SetAutoAlso) and nothing else:
// only names of the fixed list, only while the owner's own row auto_actions
// says safe. On a sealed charter it asks for the seal's passphrase at the
// keyboard and seals the changed charter with it. It reaches nothing.
func cmdAlone(args []string) error {
	fs := flag.NewFlagSet("alone", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	allow := fs.String("allow", "", "names to add, separated by commas; \"updates\" adds every name that installs updates")
	deny := fs.String("deny", "", "names to take away, separated by commas; \"updates\" takes those away, \"all\" every one")
	fs.Parse(args)
	if *env == "" {
		return fmt.Errorf("alone needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "CHARTER.md")
	c, err := charter.Load(path)
	if err != nil {
		return err
	}
	if *allow == "" && *deny == "" {
		printAlone(dir, c)
		return nil
	}
	on := map[string]bool{}
	for _, id := range c.Rules.AutoAlso {
		on[id] = true
	}
	for _, n := range names(*allow) {
		if !charter.AlsoAllowed[n] {
			return fmt.Errorf("%q is not a name that can be added. \"whitehat alone -env %s\" lists them", n, dir)
		}
		on[n] = true
	}
	for _, n := range names(*deny) {
		if n == "all" {
			on = map[string]bool{}
			continue
		}
		if !charter.AlsoAllowed[n] {
			return fmt.Errorf("%q is not a name on the list. \"whitehat alone -env %s\" lists them", n, dir)
		}
		delete(on, n)
	}
	var want []string
	for _, a := range charter.AlsoList {
		if on[a.ID] {
			want = append(want, a.ID)
		}
	}
	if strings.Join(want, ",") == strings.Join(listed(c), ",") {
		fmt.Println("Nothing to change.")
		printAlone(dir, c)
		userTaskFor(dir, c)
		return nil
	}
	pass := ""
	if c.Seal.Intact() {
		if pass, err = readPassphrase("The charter is sealed. Passphrase of the seal: "); err != nil {
			return err
		}
	}
	if err := charter.SetAutoAlso(path, want, "the command whitehat alone", pass, time.Now()); err != nil {
		return err
	}
	if c, err = charter.Load(path); err != nil {
		return err
	}
	agent.AcceptRule(dir, "auto_actions_also", c)
	if c.Seal.Sealed {
		fmt.Println("The charter is changed and sealed again with your passphrase.")
	} else {
		fmt.Println("The charter is changed.")
	}
	printAlone(dir, c)
	userTaskFor(dir, c)
	return nil
}

// userTaskFor makes the task "whitehat updates as you" when an updater of the
// person's own folder is ticked and the task is not there yet: those run only
// as the person, never from the elevated hourly task.
func userTaskFor(dir string, c *charter.Charter) {
	if runtime.GOOS != "windows" {
		return
	}
	asYou := false
	for _, n := range c.Rules.AutoAlso {
		asYou = asYou || (charter.AsYou[n] && remediate.ForThisSystem(n))
	}
	if !asYou {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tasks, err := health.ReadTasks(ctx)
	if err == nil {
		for _, t := range tasks {
			if t.Name == remediate.UserTaskName {
				return
			}
		}
	}
	exe, _ := os.Executable()
	if err := remediate.RegisterUserTask(ctx, health.Want(exe), dir); err != nil {
		fmt.Printf("scoop and npm run only as you, from the task %q, and it could not be made: %v\nFrom a PowerShell that is not elevated: scripts\\Schedule-Reports.ps1 -UserUpdates\n", remediate.UserTaskName, err)
		return
	}
	fmt.Printf("Made the task %q for your account: it runs scoop and npm as you, without administrator rights, once an hour while you are signed in.\n", remediate.UserTaskName)
}

// names reads a list of names; "updates" stands for every name that installs
// or fetches updates (charter.Updates).
func names(list string) []string {
	var out []string
	for _, n := range strings.Split(list, ",") {
		switch n = strings.ToLower(strings.TrimSpace(n)); n {
		case "":
		case "updates":
			out = append(out, charter.Updates...)
		default:
			out = append(out, n)
		}
	}
	return out
}

// listed is the charter's names in the order of charter.AlsoList.
func listed(c *charter.Charter) []string {
	on := map[string]bool{}
	for _, id := range c.Rules.AutoAlso {
		on[id] = true
	}
	var out []string
	for _, a := range charter.AlsoList {
		if on[a.ID] {
			out = append(out, a.ID)
		}
	}
	return out
}

func printAlone(dir string, c *charter.Charter) {
	on := map[string]bool{}
	for _, id := range c.Rules.AutoAlso {
		on[id] = true
	}
	if c.Seal.Tripped() {
		fmt.Println("SEAL BROKEN: " + c.Seal.Why() + ".")
		fmt.Println("What is listed here is what whitehat keeps to until you seal again, not what the changed charter says. Nothing can be changed here before that: whitehat seal -env " + dir)
	}
	fmt.Printf("auto_actions: %s\n", c.Rules.AutoActions)
	if c.Rules.AutoActions != "safe" {
		fmt.Println("whitehat does nothing alone, and a name can be added only when that row says safe. It is yours to set.")
	}
	fmt.Println("What whitehat may do alone beyond its safe list:")
	for _, a := range charter.AlsoList {
		mark := "no "
		if on[a.ID] {
			mark = "yes"
		}
		fmt.Printf("  %s  %-20s %s\n", mark, a.ID, a.What)
	}
	printFound()
	fmt.Printf("To change it: whitehat alone -env %s -allow <name> or -deny <name> (\"updates\" names every updater at once)\n", dir)
}

// printFound says which package managers and updaters this computer has. It
// runs none of them.
func printFound() {
	if !remediate.Supported {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	found, err := remediate.Find(ctx, remediate.Local)
	if err != nil {
		fmt.Println("whitehat could not look for the updaters on this computer: " + err.Error())
		return
	}
	if len(found) == 0 {
		return
	}
	fmt.Println("Updaters found on this computer:")
	for _, f := range found {
		how := f.Note
		if c, ok := f.Managed(remediate.ThisOS()); ok {
			how = "through " + c.ID
		}
		if f.Problem != "" {
			how = f.Problem
		}
		fmt.Printf("  %s\n      %s\n", f.Said(), how)
	}
}
