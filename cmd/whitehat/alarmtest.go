package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/alarmtest"
	"whitehat/internal/badaddr"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/contain"
	"whitehat/internal/notify"
	"whitehat/internal/watch"
)

// alarmTestDue runs the weekly alarm test from the hourly task when the
// charter says live_drill: weekly and a week has passed (internal/alarmtest).
func alarmTestDue(ctx context.Context, env string, now time.Time) {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil || c.Rules.LiveDrill != "weekly" {
		return
	}
	dir := admindir.Dir()
	if dir == "" || !alarmtest.Due(dir, now) {
		return
	}
	if _, err := runAlarmTest(ctx, env, c); err != nil {
		fmt.Println("whitehat: the alarm test could not run:", err)
	}
}

// runAlarmTest runs the test once, with this computer's own account tools,
// live watch and phone address.
func runAlarmTest(ctx context.Context, env string, c *charter.Charter) (alarmtest.Record, error) {
	dir := admindir.Dir()
	if dir == "" {
		return alarmtest.Record{}, errors.New("Windows does not say where its ProgramData folder is")
	}
	if err := admindir.Ensure(dir); err != nil {
		return alarmtest.Record{}, err
	}
	release, err := admindir.Lock(filepath.Join(dir, "alarm-test.lock"))
	if err != nil {
		if errors.Is(err, admindir.ErrHeld) {
			return alarmtest.Record{}, fmt.Errorf("another alarm test runs now: %w", err)
		}
		return alarmtest.Record{}, fmt.Errorf("the alarm test could not start: %w", err)
	}
	defer release()
	fmt.Println("whitehat: running the weekly alarm test; this takes a few minutes.")
	opt := alarmtest.Options{
		Dir: dir, Sys: alarmtest.Local(), Log: os.Stdout,
		Now: func() time.Time { return time.Now().UTC() },
		Watching: func() bool {
			st, ok := watch.LoadStatus(env)
			return ok && st.Running(time.Now().UTC())
		},
		Delivered: func(ctx context.Context, code string, since time.Time) (bool, error) {
			return notify.Delivered(ctx, env, code, since, nil)
		},
		NotCheckable: notify.ErrNotCheckable,
	}
	if _, ok := notify.Load(env); ok && c.Rules.Notifications == "urgent" {
		opt.Phone = func(ctx context.Context, code string) error {
			return notify.SendTest(ctx, env, code, time.Now().UTC(), nil)
		}
	}
	rec, err := alarmtest.Run(ctx, opt)
	ev := map[string]string{"account": rec.Account}
	for _, p := range rec.Parts {
		ev[p.Name] = p.Result
	}
	evidence(env, "alarm-test", ev, nil)
	return rec, err
}

// cmdAlarmTest is "whitehat alarmtest": run the alarm test now, or say how
// the last one went.
func cmdAlarmTest(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("alarmtest", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (holds CHARTER.md)")
	status := fs.Bool("status", false, "say how the last alarm test went, and change nothing")
	parse(fs, args)
	if *status {
		r, ok := alarmtest.Last(admindir.Dir())
		if !ok {
			fmt.Println("No alarm test has run on this computer.")
			return nil
		}
		printAlarmTest(r)
		return nil
	}
	if *env == "" {
		return errors.New("alarmtest needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	if !collect.Elevated() {
		return needsAdmin("the alarm test adds and removes an account, so it needs administrator rights", fs, map[string]string{"env": wholePath(*env)})
	}
	c, err := charter.Load(filepath.Join(*env, "CHARTER.md"))
	if err != nil {
		return err
	}
	if err := sealGate(*env); err != nil {
		return err
	}
	r, err := runAlarmTest(ctx, *env, c)
	if err != nil {
		return err
	}
	printAlarmTest(r)
	return nil
}

func printAlarmTest(r alarmtest.Record) {
	fmt.Printf("Alarm test of %s:\n", r.At.Local().Format("2006-01-02 15:04"))
	for _, p := range r.Parts {
		fmt.Printf("  %-10s %-9s %s\n", p.Name, p.Result, p.Why)
	}
	for _, p := range r.Problems {
		fmt.Println("  note: " + p)
	}
}

// watchAlarmTest lets the live watch note the alarm test's account.
func watchAlarmTest(opt *watch.Options, elevated bool) {
	dir := admindir.Dir()
	if dir == "" {
		return
	}
	opt.Drill = func() string { return alarmtest.Running(dir, time.Now().UTC()) }
	opt.Saw = func(account string, at time.Time) {
		if !elevated {
			fmt.Println("the alarm test's account was seen, and without administrator rights the watch cannot note it for the test")
			return
		}
		if err := alarmtest.Saw(dir, account, at); err != nil {
			fmt.Println("could not note the alarm test's account:", err)
		}
	}
}

// watchBadAddresses lets the live watch match connections with the lists of
// known attacker addresses in the threat data, read again each hour, and
// block one under containment: auto.
func watchBadAddresses(opt *watch.Options, env, data string, elevated bool) {
	var list *badaddr.List
	var read time.Time
	opt.Bad = func(a netip.Addr) (watch.Listed, bool) {
		if time.Since(read) > time.Hour {
			read = time.Now()
			if l, _ := badaddr.Load(data); l != nil && l.Len() > 0 {
				list = l
			}
		}
		if list == nil {
			return watch.Listed{}, false
		}
		h, ok := list.Match(a)
		if !ok {
			return watch.Listed{}, false
		}
		return watch.Listed{Words: badaddrWords(h), Botnet: h.Source == "feodo"}, true
	}
	opt.Block = func(ctx context.Context, a netip.Addr) string {
		return blockAlone(ctx, env, a, elevated)
	}
}

// badaddrWords names the list an address is on, in a few words.
func badaddrWords(h badaddr.Hit) string {
	w := "a list of hijacked networks"
	if h.Source == "feodo" {
		w = "a list of botnet command servers"
		if h.Detail != "" {
			w += ": " + h.Detail
		}
	}
	return w
}

// autoBlockFor is how long a block the watch makes by itself lasts. Lists
// change; a person can make it last longer by blocking the address again.
const autoBlockFor = 7 * 24 * time.Hour

// blockAlone blocks one address the live watch found on a list of known
// attacker addresses, when the charter says containment: auto. It returns
// what was done, for the record.
func blockAlone(ctx context.Context, env string, a netip.Addr, elevated bool) string {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	switch {
	case err != nil:
		return "not blocked: the charter could not be read"
	case !c.Rules.ContainsAlone():
		r := c.Rules.Containment
		if r == "" {
			r = "off"
		}
		return "not blocked: the charter says containment: " + r
	case !elevated:
		return "not blocked: the watch is not running as administrator"
	case !a.Is4():
		return "not blocked: whitehat blocks IPv4 addresses only"
	}
	if err := sealGate(env); err != nil {
		return "not blocked: " + strings.TrimSpace(err.Error())
	}
	now := time.Now().UTC()
	// Blocks of a week ago are taken off first, so the list of blocks does
	// not fill up with old ones.
	contain.Expire(ctx, env, nil, now)
	st, err := contain.Block(ctx, env, a, contain.Options{Never: neverBlock(c), For: autoBlockFor}, now)
	if err != nil {
		return "not blocked: " + strings.TrimSpace(err.Error())
	}
	evidence(env, "contain", map[string]string{"action": "block", "address": a.String(), "by": "the live watch", "already": fmt.Sprint(st.Already)}, []string{filepath.Join(env, contain.FileName)})
	return "blocked " + a.String() + " at this computer's firewall for 7 days (undo: whitehat contain -undo " + a.String() + ")"
}
