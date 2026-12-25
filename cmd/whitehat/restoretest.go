package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/restoretest"
)

// restoreLimit is the most one restore test may take: listing the backups,
// reading last week's copies back and leaving the new files.
const restoreLimit = 10 * time.Minute

// restoreTestDue runs the weekly sample restore from the hourly task when the
// charter says live_drill: weekly and a week has passed
// (internal/restoretest). On a computer with nothing built for it, nothing
// happens.
func restoreTestDue(ctx context.Context, env string, now time.Time) {
	if restoretest.Local() == nil {
		return
	}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil || c.Rules.LiveDrill != "weekly" {
		return
	}
	dir := admindir.Dir()
	if dir == "" || !restoretest.Due(dir, now) {
		return
	}
	if _, err := runRestoreTest(ctx); err != nil {
		fmt.Println("whitehat: the restore test could not run:", err)
	}
}

// runRestoreTest runs the test once on this computer, holding its lock.
func runRestoreTest(ctx context.Context) (restoretest.Record, error) {
	sys := restoretest.Local()
	if sys == nil {
		return restoretest.Record{}, restoretest.ErrNotBuilt
	}
	dir := admindir.Dir()
	if dir == "" {
		return restoretest.Record{}, errors.New("this computer does not say where whitehat's own folder is")
	}
	if err := admindir.Ensure(dir); err != nil {
		return restoretest.Record{}, err
	}
	release, err := admindir.Lock(filepath.Join(dir, "restore-test.lock"))
	if err != nil {
		if errors.Is(err, admindir.ErrHeld) {
			return restoretest.Record{}, fmt.Errorf("another restore test runs now: %w", err)
		}
		return restoretest.Record{}, fmt.Errorf("the restore test could not start: %w", err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, restoreLimit)
	defer cancel()
	fmt.Println("whitehat: running the weekly restore test.")
	return restoretest.Run(ctx, restoretest.Options{
		Dir: dir, Sys: sys, Log: os.Stdout,
		Now: func() time.Time { return time.Now().UTC() },
	})
}

// cmdRestoreTest is "whitehat restoretest": run the restore test now, or say
// how the last one went.
func cmdRestoreTest(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("restoretest", flag.ExitOnError)
	status := fs.Bool("status", false, "say how the last restore test went, and change nothing")
	parse(fs, args)
	if *status {
		r, ok := restoretest.Last(admindir.Dir())
		if !ok {
			fmt.Println("No restore test has run on this computer.")
			return nil
		}
		printRestoreTest(r)
		return nil
	}
	if restoretest.Local() == nil {
		return errors.New("the restore test reads back from File History (Windows) or Time Machine (macOS); on this system there is nothing it can read back")
	}
	if !collect.Elevated() {
		return needsAdmin("the restore test reads every account's backup and leaves a file for each, so it needs administrator rights", fs, nil)
	}
	r, err := runRestoreTest(ctx)
	if err != nil {
		return err
	}
	printRestoreTest(r)
	return nil
}

func printRestoreTest(r restoretest.Record) {
	fmt.Printf("Restore test of %s:\n", r.At.Local().Format("2006-01-02 15:04"))
	if len(r.Last) == 0 && len(r.Places) == 0 && len(r.Problems) == 0 {
		fmt.Println("  no backup on this computer that whitehat can read back")
	}
	for _, p := range r.Last {
		fmt.Printf("  %-13s %-16s %-8s %s\n", p.Kind, orDash(p.Account), p.Result, p.Detail)
	}
	for _, p := range r.Places {
		if p.Result == restoretest.Skip {
			fmt.Printf("  %-13s %-16s no test file left: %s\n", p.Kind, orDash(p.Account), p.Detail)
		} else {
			fmt.Printf("  %-13s %-16s test file left: %s\n", p.Kind, orDash(p.Account), p.Path)
		}
	}
	for _, p := range r.Problems {
		fmt.Println("  note: " + p)
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
