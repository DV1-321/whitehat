package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/charter"
	"whitehat/internal/health"
	"whitehat/internal/remediate"
	"whitehat/internal/wording"
)

// cmdAlone is "whitehat alone": the owner says, by name, what whitehat may do
// by itself beyond its safe list, or takes that back. It writes the one row
// auto_actions_also of the charter (charter.SetAutoAlso) and nothing else:
// only names of the fixed list, only while the owner's own row auto_actions
// says safe. On a sealed charter it asks for the seal's passphrase at the
// keyboard and seals the changed charter with it. It reaches nothing.
//
// -recommended and -rules write the rows of what whitehat may do on this
// computer (charter.SetOwnRules): -recommended yes switches on the ones the
// setup program's question offers, no switches them off; -rules sets rows by
// name to one of their own values. The setup programs run -recommended with
// the owner's answer.
func cmdAlone(args []string) error {
	fs := flag.NewFlagSet("alone", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	allow := fs.String("allow", "", "names to add, separated by commas; \"updates\" adds every name that installs updates on this computer's system")
	deny := fs.String("deny", "", "names to take away, separated by commas; \"updates\" takes those away, \"all\" every one")
	recommended := fs.String("recommended", "", "yes or no: let whitehat take care of the safe things by itself on this computer, or stop it (rows "+strings.Join(charter.Recommended, ", ")+")")
	rules := fs.String("rules", "", "rows to set, as row=value separated by commas, for example live_drill=weekly,containment=auto (the rows: "+ownRuleNames()+")")
	parse(fs, args)
	own := *recommended != "" || *rules != ""
	if named := false; own {
		// What goes by these rows is the hourly task, so without -env the
		// folder it looks after is the one that is meant, as with "whitehat
		// update -auto". The setup programs name none.
		fs.Visit(func(f *flag.Flag) { named = named || f.Name == "env" })
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		if tasks, err := listTasks(ctx); err == nil && !named {
			if had, _, _ := health.Set(tasks, installedCopy()); had != "" {
				*env = had
			}
		}
		cancel()
	}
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
	if own {
		if *allow != "" || *deny != "" {
			return fmt.Errorf("-allow and -deny go in a command of their own, apart from -recommended and -rules")
		}
		return setOwn(dir, c, *recommended, *rules)
	}
	if *allow == "" && *deny == "" {
		printAlone(dir, c)
		return nil
	}
	on := map[string]bool{}
	for _, id := range c.Rules.AutoAlso {
		on[id] = true
	}
	for _, n := range names(*allow, true) {
		if !charter.AlsoAllowed[n] {
			return fmt.Errorf("%q is not a name that can be added. \"whitehat alone -env %s\" lists them", n, wording.Arg(dir))
		}
		on[n] = true
	}
	for _, n := range names(*deny, false) {
		if n == "all" {
			on = map[string]bool{}
			continue
		}
		if !charter.AlsoAllowed[n] {
			return fmt.Errorf("%q is not a name on the list. \"whitehat alone -env %s\" lists them", n, wording.Arg(dir))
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
// person's own folder is ticked and the task is not there or not as it should
// be: those run only as the person, never from the elevated hourly task. A
// task the owner disabled, or one of another account, is left as it is, and
// nothing is made while the seal is broken.
func userTaskFor(dir string, c *charter.Charter) {
	if runtime.GOOS != "windows" || c.Seal.Tripped() {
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
	problem, again, err := userTaskState(ctx, dir)
	switch {
	case err == nil && problem == "":
		return
	case err == nil && !again:
		fmt.Printf("scoop and npm run only as you, from the task %q, which %s.\n", remediate.UserTaskName, problem)
		return
	}
	exe, _ := os.Executable()
	if err := remediate.RegisterUserTask(ctx, health.Want(exe), dir); err != nil {
		fmt.Printf("scoop and npm run only as you, from the task %q, and it could not be made: %v\nIt can also be made %s\n", remediate.UserTaskName, err, remediate.UserTaskHow(dir))
		return
	}
	fmt.Printf("Made the task %q for your account: it runs scoop and npm as you, without administrator rights, once an hour while you are signed in.\n", remediate.UserTaskName)
}

// userTaskState says what is wrong with the task "whitehat updates as you" of
// the account this runs as, for the environment folder dir ("" when nothing
// is), and whether registering it again puts that right (health.UserTask).
func userTaskState(ctx context.Context, dir string) (string, bool, error) {
	tasks, err := health.ReadTasks(ctx)
	if err != nil {
		return "", false, err
	}
	exe, _ := os.Executable()
	me := ""
	if u, err := user.Current(); err == nil {
		me = u.Username
	}
	problem, again := health.UserTask(tasks, health.Want(exe), dir, me)
	return problem, again, nil
}

// names reads a list of names. "updates" stands for the names that install or
// fetch updates (charter.Updates): to add, those of this computer's system,
// as "Manage all updates" on the Settings page ticks them; to take away,
// every one.
func names(list string, add bool) []string {
	var out []string
	for _, n := range strings.Split(list, ",") {
		switch n = strings.ToLower(strings.TrimSpace(n)); n {
		case "":
		case "updates":
			for _, u := range charter.Updates {
				if !add || remediate.ForThisSystem(u) {
					out = append(out, u)
				}
			}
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

// setOwn is "whitehat alone -recommended" and "-rules".
func setOwn(dir string, c *charter.Charter, recommended, rules string) error {
	want := map[string]string{}
	switch strings.ToLower(strings.TrimSpace(recommended)) {
	case "":
	case "yes", "no":
		on := map[string]bool{}
		for _, k := range charter.Recommended {
			on[k] = strings.EqualFold(strings.TrimSpace(recommended), "yes")
		}
		// A no is kept where it changes nothing, so the setup program does
		// not ask again as if nobody had answered.
		want = charter.Ticks(c.Rules, on, true)
	default:
		return fmt.Errorf("-recommended takes yes or no, not %q", recommended)
	}
	for _, kv := range strings.Split(rules, ",") {
		if kv = strings.TrimSpace(kv); kv == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return fmt.Errorf("-rules takes row=value, not %q", kv)
		}
		want[strings.ToLower(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
	}
	if c.Seal.Tripped() {
		return fmt.Errorf("the seal on the charter is broken (%s), so nothing was changed. If the change to the charter was yours, seal it again first: whitehat seal -env %s", c.Seal.Why(), wording.Arg(dir))
	}
	path := filepath.Join(dir, "CHARTER.md")
	fmt.Println("Your charter: " + path)
	pass := ""
	if len(want) > 0 && c.Seal.Intact() {
		p, err := askPass("The charter is sealed. Passphrase of the seal: ")
		if err != nil {
			return err
		}
		pass = p
	}
	changed, err := charter.SetOwnRules(path, want, "the command whitehat alone", pass, time.Now())
	if after, lerr := charter.Load(path); lerr == nil {
		for _, k := range changed {
			agent.AcceptRule(dir, k, after)
		}
		c = after
	}
	if err != nil {
		if len(changed) > 0 {
			return fmt.Errorf("%s changed, and then: %w", strings.Join(changed, ", "), err)
		}
		return err
	}
	if len(changed) == 0 {
		fmt.Println("Nothing to change.")
	} else if c.Seal.Sealed {
		fmt.Println("The charter is changed (" + strings.Join(changed, ", ") + ") and sealed again with your passphrase.")
	} else {
		fmt.Println("The charter is changed: " + strings.Join(changed, ", ") + ".")
	}
	if strings.TrimSpace(rules) == "" {
		printRecommended(c)
	} else {
		printOwn(c)
	}
	return nil
}

// printRecommended says in plain words what -recommended, the setup
// programs' question, left whitehat doing.
func printRecommended(c *charter.Charter) {
	if on, _ := charter.RecommendedOn(c.Rules); on {
		fmt.Println("whitehat takes care of the safe things by itself: it switches this computer's protections back on when they go off, repairs its own files, tests its alarms and your backup each week, blocks addresses that public lists name as attackers', and closes ports nobody has used for 30 days.")
	} else {
		fmt.Println("whitehat does not take care of the safe things by itself; it tells you about them instead.")
	}
	if c.Rules.AutoActions == "none" {
		fmt.Println("Fix this does nothing yet either. To let whitehat fix what you press Fix this on: open whitehat, Settings, What whitehat does alone, and choose \"Fix what I press Fix this on\".")
	}
	fmt.Println("To change any of it: open whitehat, then Settings, What whitehat does alone.")
}

func ownRuleNames() string {
	var out []string
	for _, o := range charter.OwnRules {
		out = append(out, o.Key)
	}
	return strings.Join(out, ", ")
}

// printOwn says what whitehat may do on this computer, row by row.
func printOwn(c *charter.Charter) {
	fmt.Println("What whitehat may do on this computer:")
	for _, o := range charter.OwnRules {
		mark := "no "
		if o.IsOn(c.Rules) {
			mark = "yes"
		}
		fmt.Printf("  %s  %-14s %-8s %s\n", mark, o.Key, o.Value(c.Rules), o.What)
	}
	if c.Rules.AutoActions == "none" {
		fmt.Println("auto_actions: none means whitehat only reports: Fix this does nothing either. whitehat alone -rules auto_actions=approve lets it fix what you press Fix this on.")
	}
}

func printAlone(dir string, c *charter.Charter) {
	on := map[string]bool{}
	for _, id := range c.Rules.AutoAlso {
		on[id] = true
	}
	if c.Seal.Tripped() {
		fmt.Println("SEAL BROKEN: " + c.Seal.Why() + ".")
		fmt.Println("What is listed here is what whitehat keeps to until you seal again, not what the changed charter says. Nothing can be changed here before that: whitehat seal -env " + wording.Arg(dir))
	}
	printOwn(c)
	if c.Rules.AutoActions != "safe" {
		fmt.Println("whitehat does nothing alone, and a name below can be added only when auto_actions says safe: whitehat alone -env " + wording.Arg(dir) + " -rules auto_actions=safe")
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
	fmt.Printf("To change it: whitehat alone -env %s -allow <name> or -deny <name> (\"updates\" adds every updater of this system at once, or takes every updater away)\n", wording.Arg(dir))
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
