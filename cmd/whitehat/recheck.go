package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/fix"
	"whitehat/internal/recheck"
	"whitehat/internal/report"
)

// cmdRecheck reads this computer again and assesses, so that a problem that
// was just fixed stops showing as open. See internal/recheck.
func cmdRecheck(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("recheck", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data (env WHITEHAT_DATA)")
	pause := fs.Bool("pause", false, "wait for Enter before exiting (used when started from the button page)")
	fs.Parse(args)
	if *pause {
		defer func() {
			if err != nil {
				fmt.Fprintln(os.Stderr, "whitehat:", err)
				err = nil
			}
			fmt.Print("\nPress Enter to close this window.")
			bufio.NewReader(os.Stdin).ReadString('\n')
		}()
	}
	if *env == "" {
		return fmt.Errorf("recheck needs -env: the folder with CHARTER.md, where the inventory and the reports are kept")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	return recheckNow(ctx, dir, *data, "you asked")
}

// recheckHost names the charter host this computer is, if whitehat can
// collect it here: a host with collector osquery.
func recheckHost(dir string, c *charter.Charter, now time.Time) (string, error) {
	name := fix.LocalHost(dir, c, now)
	if name == "" {
		h, _ := os.Hostname()
		name = strings.ToLower(h)
	}
	h, ok := c.Host(name)
	if !ok || h.Collector != "osquery" {
		return "", fmt.Errorf("this computer (%s) is not a host with collector osquery in the charter, so whitehat cannot read it again from here. Collect from the host as you usually do, then assess", name)
	}
	return h.Name, nil
}

// hostFindings returns the newest assessment's findings about one host, by
// key. An environment without an assessment has none.
func hostFindings(dir, host string) map[string]assess.Finding {
	out := map[string]assess.Finding{}
	all, err := fix.Latest(dir)
	if err != nil {
		return out
	}
	for _, f := range all {
		if f.Host == host {
			out[f.Key] = f
		}
	}
	return out
}

func titles(m map[string]assess.Finding) []string {
	out := make([]string, 0, len(m))
	for _, f := range m {
		out = append(out, f.Title+" ("+f.Severity+")")
	}
	sort.Strings(out)
	return out
}

// recheckNow collects this computer into the environment's inventory and
// assesses. It is only ever started by a person: by "whitehat recheck", by
// the page's button, or as the last step of a fix they asked for. (A run
// alone may call it too, and then only when the charter allows unattended
// collection; see cmdRemediate.) It reads; it changes nothing on the computer.
func recheckNow(ctx context.Context, dir, data, why string) error {
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	host, err := recheckHost(dir, c, now)
	if err != nil {
		return err
	}
	if !collect.Elevated() {
		return fmt.Errorf("reading this computer again needs administrator rights (root on Linux): without them several checks cannot look, and a finding could seem gone when it is not. Run this from an elevated prompt")
	}
	before := hostFindings(dir, host)
	st := recheck.Status{Started: now, Host: host, Why: why}
	if err := recheck.Save(dir, st); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note the check:", err)
	}
	fail := func(err error) error {
		st.Ended, st.Error = time.Now().UTC(), strings.Join(strings.Fields(err.Error()), " ")
		if !strings.HasSuffix(st.Error, ".") {
			st.Error += "."
		}
		recheck.Save(dir, st)
		return err
	}
	fmt.Fprintf(os.Stderr, "\nReading %s again, so that the findings show how it stands now (read-only; this can take a few minutes)...\n", host)
	inv := filepath.Join(dir, "inventory")
	if err := os.MkdirAll(inv, 0o750); err != nil {
		return fail(err)
	}
	out := filepath.Join(inv, fmt.Sprintf("%s-%s.json", host, now.Format("20060102T150405Z")))
	cargs := []string{"-env", dir, "-host", host, "-o", out}
	if c.Rules.MinOsquery != "" {
		cargs = append(cargs, "-min-osquery", c.Rules.MinOsquery)
	}
	if err := cmdCollect(ctx, cargs); err != nil {
		return fail(fmt.Errorf("the collection did not finish: %w", err))
	}
	if err := cmdAssess(ctx, []string{"-env", dir, "-data", data, "-pdf"}); err != nil {
		return fail(fmt.Errorf("the assessment did not finish: %w", err))
	}
	after := hostFindings(dir, host)
	gone, still, added := map[string]assess.Finding{}, map[string]assess.Finding{}, map[string]assess.Finding{}
	for k, f := range before {
		if _, ok := after[k]; !ok {
			gone[k] = f
		}
	}
	// A finding the owner said they expect is still seen, and is not open.
	expected := map[string]assess.Finding{}
	if all, err := fix.Latest(dir); err == nil {
		for k := range report.Expected(dir, all) {
			if f, ok := after[k]; ok {
				expected[k] = f
			}
		}
	}
	for k, f := range after {
		if _, ok := expected[k]; ok {
			continue
		}
		if _, ok := before[k]; ok {
			still[k] = f
		} else {
			added[k] = f
		}
	}
	st.Ended, st.Gone, st.Still, st.New = time.Now().UTC(), titles(gone), titles(still), titles(added)
	st.Expected = titles(expected)
	if err := recheck.Save(dir, st); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note the check:", err)
	}
	fmt.Println()
	fmt.Println(st.Text())
	for _, t := range st.Gone {
		fmt.Println("  gone:  " + t)
	}
	for _, t := range st.New {
		fmt.Println("  new:   " + t)
	}
	for _, t := range st.Still {
		fmt.Println("  still: " + t)
	}
	for _, t := range st.Expected {
		fmt.Println("  you expect this: " + t)
	}
	return nil
}

// recheckAfter is the last step of a fix on this computer. A check that
// cannot run is said and is not an error of the fix.
func recheckAfter(ctx context.Context, dir, data string) {
	if err := recheckNow(ctx, dir, data, "after a fix"); err != nil {
		fmt.Fprintln(os.Stderr, "\nwhitehat could not read this computer again by itself:", err)
		fmt.Fprintln(os.Stderr, "The findings stay as they were until it is collected and assessed again: whitehat recheck -env "+dir+"  (elevated)")
	}
}
