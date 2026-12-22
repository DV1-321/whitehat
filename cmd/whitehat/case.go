package main

import (
	"flag"
	"fmt"
	"path/filepath"
	"time"

	"whitehat/internal/incident"
	"whitehat/internal/report"
	"whitehat/internal/wording"
)

// cmdCase is "whitehat case": the case files of an environment (see
// internal/incident). It reads and writes cases/ in the environment folder
// and nothing else; it reaches no host.
func cmdCase(args []string) error {
	fs := flag.NewFlagSet("case", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	show := fs.String("show", "", "print one case: the signs, the steps, and whether the evidence files are unchanged")
	done := fs.String("done", "", "mark a step of this case as done; needs -step")
	step := fs.String("step", "", "the step's name, as -show prints it in brackets")
	closeID := fs.String("close", "", "close this case; needs -note")
	open := fs.String("open", "", "open a case yourself for this host of the charter")
	note := fs.String("note", "", "one line in your own words: why you open it, what you did, or how it ended")
	fs.Bool("list", false, "list the cases (the default)")
	fs.Parse(args)
	if *env == "" {
		return fmt.Errorf("case needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	switch {
	case *open != "":
		c, err := report.OpenCase(dir, *open, *note, now)
		if err != nil {
			return err
		}
		fmt.Print(c.Text(dir, *env))
		return nil
	case *done != "":
		if *step == "" {
			return fmt.Errorf("-done needs -step <name>; -show %s prints the names", *done)
		}
		c, err := incident.Find(dir, *done)
		if err != nil {
			return err
		}
		if err := c.Mark(*step, "you", *note, now); err != nil {
			return err
		}
		if err := c.Save(dir); err != nil {
			return err
		}
		d, t := c.Progress()
		fmt.Printf("Marked %q on case %s: %d of %d steps.\n", *step, c.ID, d, t)
		if next, ok := c.Next(); ok {
			fmt.Println("Next: " + c.Words(next.Text, *env))
		} else {
			fmt.Printf("Every step is marked. Close it: whitehat case -env %s -close %s -note \"how it ended\"\n", wording.Arg(*env), c.ID)
		}
		return nil
	case *closeID != "":
		c, err := incident.Find(dir, *closeID)
		if err != nil {
			return err
		}
		if err := c.Close(*note, now); err != nil {
			return err
		}
		if err := c.Save(dir); err != nil {
			return err
		}
		d, t := c.Progress()
		fmt.Printf("Closed case %s with %d of %d steps marked. It stays in %s.\n", c.ID, d, t, filepath.Join(*env, incident.Dir))
		return nil
	case *show != "":
		c, err := incident.Find(dir, *show)
		if err != nil {
			return err
		}
		fmt.Print(c.Text(dir, *env))
		return nil
	}
	cases := incident.Load(dir)
	if len(cases) == 0 {
		fmt.Printf("There are no cases in %s.\nwhitehat opens one when a host shows two or more signs of an attack, or was in contact with a botnet's command server (whitehat agent). You can open one yourself: whitehat case -env %s -open <host>\n",
			filepath.Join(*env, incident.Dir), wording.Arg(*env))
		return nil
	}
	for _, c := range cases {
		d, t := c.Progress()
		state := "open  "
		if !c.Open() {
			state = "closed"
		}
		fmt.Printf("%s  %s  %-12s %d of %d steps  opened %s\n", state, c.ID, c.Host, d, t, c.Opened.UTC().Format("2006-01-02 15:04 UTC"))
	}
	fmt.Printf("\nRead one: whitehat case -env %s -show <name>\n", wording.Arg(*env))
	return nil
}
