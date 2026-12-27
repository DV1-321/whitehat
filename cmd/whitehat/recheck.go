package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/fix"
	"whitehat/internal/hostname"
	"whitehat/internal/progress"
	"whitehat/internal/recheck"
	"whitehat/internal/remediate"
	"whitehat/internal/report"
	"whitehat/internal/safefile"
	"whitehat/internal/snapshot"
	"whitehat/internal/wording"
)

// cmdRecheck reads this computer again (or, with -host, another Windows host
// of the charter) and assesses, so that a problem that was just fixed stops
// showing as open. See internal/recheck.
func cmdRecheck(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("recheck", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data (env WHITEHAT_DATA)")
	pause := fs.Bool("pause", false, "wait for Enter before exiting (used when started from the button page)")
	other := fs.String("host", "", "read another Windows host of the charter again instead of this computer, over your own SSH access to it (the ssh column of the charter); read-only, and the whitehat installed there does the reading")
	parse(fs, args)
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
	where := dataOf(*data, dir)
	if again, err := recheckAsAdmin(dir, where, *other, *pause); again {
		return err
	}
	return recheckNow(ctx, dir, where, "you asked", strings.ToLower(strings.TrimSpace(*other)), nil)
}

// recheckAsAdmin starts "whitehat recheck" of this computer again with
// administrator rights when a person typed it without them: Windows asks, or
// sudo does, as for "whitehat tasks -register". The folders are handed on by
// their whole paths, because the new start is somewhere else and may be
// another account. again reports that it did so. Where nobody can be asked
// (no desktop, as over SSH), the start fails and says what to do instead.
func recheckAsAdmin(dir, data, other string, paused bool) (again bool, err error) {
	if other != "" || paused || elevated() || !atTerminal() {
		// Another host is read as you; -pause is the new start itself; and
		// where no person is at the keyboard, nobody would see the prompt.
		return false, nil
	}
	args := []string{"recheck", "-env", dir, "-pause"}
	if abs, err := filepath.Abs(data); err == nil && data != "" {
		args = append(args, "-data", abs)
	}
	again, err = asAdmin(args)
	if err != nil && thisOS == "windows" {
		// What sudo started has said itself why it did not go through.
		err = fmt.Errorf("reading this computer again needs administrator rights (root on Linux), and whitehat could not ask for them here: %v. Run it from a window opened as administrator, or press \"Check this computer\" on whitehat's page", err)
	}
	return again, err
}

// recheckHost names the charter host this computer is, if whitehat can
// collect it here: a host with collector osquery.
func recheckHost(dir string, c *charter.Charter, now time.Time) (string, error) {
	name := fix.LocalHost(dir, c, now)
	if name == "" {
		name = hostname.Own()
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
		out = append(out, title(f))
	}
	sort.Strings(out)
	return out
}

// title is how the note names a finding: its title and severity.
func title(f assess.Finding) string { return f.Title + " (" + f.Severity + ")" }

// recheckOther names the charter host to read again over SSH, and how to
// reach it. Only a Windows host with collector osquery and an ssh value can
// be read this way.
func recheckOther(c *charter.Charter, name string) (charter.Host, error) {
	h, ok := c.Host(name)
	switch {
	case !ok:
		return h, fmt.Errorf("%q is not one of the hosts in the charter", name)
	case h.Collector != "osquery" || h.OS != "windows":
		return h, fmt.Errorf("whitehat can read another host again only when it is a Windows computer with collector osquery, and %s is not. Collect from it as you usually do, then assess", h.Name)
	case h.SSH == "":
		return h, fmt.Errorf("the charter does not say how to reach %s. Add an ssh column to the Hosts table of CHARTER.md with user@address in the row of %s (only you edit the charter), or collect on %s itself", h.Name, h.Name, h.Name)
	case !remediate.ValidDest(h.SSH):
		return h, fmt.Errorf("the charter's ssh value for %s is not of the form user@host", h.Name)
	}
	return h, nil
}

// collectOther has the whitehat installed on another host collect it, over
// the SSH access of the person who started this, and puts the inventory it
// sends into the environment's inventory folder. run is that SSH access.
func collectOther(ctx context.Context, run remediate.Runner, h charter.Host, inv string) error {
	answer, err := run(ctx, recheck.RemoteScript, h.Name)
	var much *remediate.TooMuchError
	if errors.As(err, &much) {
		return err // it was reached; the error says what went wrong
	}
	var long *remediate.TooLongError
	if errors.As(err, &long) {
		// A computer that cannot be reached fails within seconds.
		return fmt.Errorf("%s was reached over SSH, but reading it did not finish in time: %w", h.Name, err)
	}
	if err != nil {
		return fmt.Errorf("%s could not be reached over SSH as %s without a password: %w", h.Name, h.SSH, err)
	}
	b, err := recheck.Inventory(h.Name, answer)
	if err != nil {
		return err
	}
	// What arrived is checked as a file under a name the assessment does not
	// read, and gets its real name only when it is that host's inventory.
	part := filepath.Join(inv, h.Name+"-arriving.part")
	if err := safefile.Write(part, b, 0o640); err != nil {
		return err
	}
	defer os.Remove(part)
	s, err := snapshot.Load(part)
	if err != nil {
		return fmt.Errorf("what %s sent is not an inventory: %w", h.Name, err)
	}
	if s.Host != h.Name {
		return fmt.Errorf("the inventory that arrived says it is of %q, not of %s", s.Host, h.Name)
	}
	out := filepath.Join(inv, fmt.Sprintf("%s-%s.json", h.Name, s.CollectedAt.UTC().Format("20060102T150405Z")))
	if err := os.Rename(part, out); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s (host %s, %d tables, osquery %s)\n", out, s.Host, len(s.Tables), s.Osquery.Version)
	return nil
}

// recheckNow collects a host into the environment's inventory and assesses:
// this computer, or with other set another Windows host of the charter, read
// over the SSH access of the person it runs as. A person starts it: by
// "whitehat recheck", by the page's button, or as the last step of a fix they
// asked for. Two things start it without one, each only where the charter
// says so: a run alone, for this computer (scheduled_collection: daily; see
// cmdRemediate), and a round of the agent, for another host whose inventory
// is a day old (scheduled_collection: hosts; see reach.go). It reads; it
// changes nothing on the host.
func recheckNow(ctx context.Context, dir, data, why, other string, tr *progress.Tracker) error {
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	var far charter.Host
	remote := other != "" && other != fix.LocalHost(dir, c, now)
	var host string
	if remote {
		if far, err = recheckOther(c, other); err != nil {
			return err
		}
		host = far.Name
	} else {
		if host, err = recheckHost(dir, c, now); err != nil {
			return err
		}
		if other != "" && other != host {
			return fmt.Errorf("%q is not this computer's name in the charter (%s) and not another host whitehat knows here", other, host)
		}
		if !collect.Elevated() {
			return fmt.Errorf("reading this computer again needs administrator rights (root on Linux): without them several checks cannot look, and a finding could seem gone when it is not. Run this from a window opened as administrator")
		}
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
	doing := "Reading " + host + " again to see that it worked. This takes a few minutes."
	if tr.Undoing() {
		doing = "Reading " + host + " again, so that the page shows how it is now. This takes a few minutes."
	}
	tr.At(progress.Check, doing)
	tr.Item(0, 2, doing)
	inv := filepath.Join(dir, "inventory")
	if err := safefile.MkdirAll(inv, 0o750); err != nil {
		return fail(err)
	}
	if remote {
		fmt.Fprintf(os.Stderr, "Over your SSH access to %s; the whitehat installed there does the reading.\n", far.SSH)
		if err := collectOther(ctx, remoteRun(far.SSH), far, inv); err != nil {
			return fail(err)
		}
	} else {
		out := filepath.Join(inv, fmt.Sprintf("%s-%s.json", host, now.Format("20060102T150405Z")))
		cargs := []string{"-env", dir, "-host", host, "-o", out}
		if c.Rules.MinOsquery != "" {
			cargs = append(cargs, "-min-osquery", c.Rules.MinOsquery)
		}
		if err := cmdCollect(ctx, cargs); err != nil {
			return fail(fmt.Errorf("the collection did not finish: %w", err))
		}
	}
	tr.Item(1, 2, "Comparing what was read with what whitehat knows.")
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
	// Why each finding still there stayed, where whitehat can say it: its
	// updaters found nothing newer, or it has no fix and needs the owner.
	for _, f := range still {
		if why := report.Stays(dir, f, st.Ended); why != "" {
			if st.Stayed == nil {
				st.Stayed = map[string]string{}
			}
			st.Stayed[title(f)] = why
		}
	}
	if err := recheck.Save(dir, st); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note the check:", err)
	}
	fmt.Println()
	fmt.Println(st.Text())
	tr.Log(st.Text())
	for _, t := range st.Gone {
		fmt.Println("  gone:  " + t)
	}
	for _, t := range st.New {
		fmt.Println("  new:   " + t)
	}
	for _, t := range st.Still {
		if why := st.Stayed[t]; why != "" {
			t += ": " + why
		}
		fmt.Println("  still: " + t)
	}
	for _, t := range st.Expected {
		fmt.Println("  you expect this: " + t)
	}
	return nil
}

// confirmDue says whether a fix made on this computer still waits for an
// inventory to confirm it, and no reading of this computer was tried since
// the fix, or the last one was six hours ago.
func confirmDue(dir, local string, now time.Time) bool {
	at := report.Unconfirmed(dir, local, now)[local]
	if at.IsZero() {
		return false
	}
	st, ok := recheck.Load(dir)
	return !ok || st.Host != local || st.Started.Before(at) || now.Sub(st.Started) >= agent.ReachRetry
}

// upgradeDue says whether this computer's newest inventory was read by an
// older whitehat than this one, and no reading was tried in the last six
// hours. A new version brings new checks; until the computer is read again
// with them, the findings are those of the old one.
func upgradeDue(dir, local string, now time.Time) bool {
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(dir, "inventory"), now)
	s := snaps[local]
	if s == nil || s.Collector.Version == "" || collect.CompareDotted(s.Collector.Version, Version) >= 0 {
		return false
	}
	st, ok := recheck.Load(dir)
	return !ok || st.Host != local || now.Sub(st.Started) >= agent.ReachRetry
}

// remoteRun is the SSH access a host is read over; a test puts its own here.
var remoteRun = func(dest string) remediate.Runner { return remediate.SSHFor(dest, recheck.RemoteLimit) }

// recheckAfter is the last step of a fix on this computer. A check that
// cannot run is said and is not an error of the fix; it is returned so the
// progress note can say it.
func recheckAfter(ctx context.Context, dir, data string, tr *progress.Tracker) error {
	return recheckHere(ctx, dir, data, "after a fix", tr)
}

// recheckHere is recheckAfter with why this computer is read again.
func recheckHere(ctx context.Context, dir, data, why string, tr *progress.Tracker) error {
	err := recheckNow(ctx, dir, data, why, "", tr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "\nwhitehat could not read this computer again by itself:", err)
		fmt.Fprintln(os.Stderr, "The findings stay as they were until it is collected and assessed again: whitehat recheck -env "+wording.Arg(dir)+"  (elevated)")
	}
	return err
}

// recheckOtherAfter is the last step of a fix made on another host over SSH:
// the same access reads that host again.
func recheckOtherAfter(ctx context.Context, dir, data, why, host string, tr *progress.Tracker) error {
	err := recheckNow(ctx, dir, data, why, host, tr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "\nwhitehat could not read "+host+" again by itself:", err)
		fmt.Fprintln(os.Stderr, "The findings stay as they were until it is collected and assessed again: whitehat recheck -env "+wording.Arg(dir)+" -host "+host)
	}
	return err
}
