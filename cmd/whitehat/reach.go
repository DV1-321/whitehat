package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/fix"
	"whitehat/internal/health"
	"whitehat/internal/llm"
	"whitehat/internal/remediate"
	"whitehat/internal/startup"
)

// What a round does beyond its own folder (internal/agent, reach.go): it
// reads another host again, puts right there what the charter lets whitehat
// put right alone, and starts one of whitehat's own tasks that has stopped.

// awayRun is the SSH access another host's protections are looked at over; a
// test puts its own here.
var awayRun = func(dest string) remediate.Runner { return remediate.SSH(dest) }

// startTask starts one of whitehat's own scheduled tasks by its fixed name;
// a test puts its own here. On Linux and macOS a job that keeps running is
// ended first, so that the one running afterwards is the installed program.
var startTask = func(ctx context.Context, name string) error {
	if thisOS != "windows" {
		s, err := startup.Here()
		if err != nil {
			return err
		}
		return s.Start(ctx, name)
	}
	// The name is one of two constants of internal/health; nothing read from
	// a task, a host or a file goes into the command.
	_, err := remediate.Local(ctx, "Start-ScheduledTask -TaskName '"+name+"' -ErrorAction Stop; 'ok'", "")
	return err
}

// adminProbe answers ok when the far side runs with administrator rights.
// It is asked first: without them every check there would fail one by one,
// and each failure would be written down as a fix that did not take.
const adminProbe = `if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { 'ok' } else { 'bad' }`

// readAway is the round's step "read": another host is read again over SSH,
// and what came of it is noted for the next round.
func readAway(ctx context.Context, dir, data, host, why string, now time.Time) error {
	err := recheckNow(ctx, dir, data, "by itself: "+why, host, nil)
	if nerr := agent.NoteReach(dir, host, func(r *agent.Reached) {
		r.ReadTried, r.ReadAs = now, Version
		switch {
		case err == nil:
			r.ReadFailed = time.Time{}
		case r.ReadFailed.IsZero():
			r.ReadFailed = now
		}
	}); nerr != nil {
		fmt.Fprintln(os.Stderr, "whitehat agent: could not note the read of "+host+":", nerr)
	}
	return err
}

// aloneAway looks at the protections of one other Windows host and puts
// right those the charter lets whitehat put right alone: what "remediate
// -apply -auto" does on the computer it runs on, with the same list, the same
// log (under that host's name) and the same answers "I expect this" left as
// they are. updates picks the controls that install updates, which take up to
// an hour; without it, the quick ones. The updaters of the person's own
// folder are never among them, and the environment folder is not handed over.
//
// why is "" when it looked, "unreachable" or "no-admin" when it could not.
func aloneAway(ctx context.Context, dir string, c *charter.Charter, h charter.Host, updates bool, now time.Time) (results []remediate.Result, why string) {
	run := awayRun(h.SSH)
	out, err := run(ctx, adminProbe, "")
	switch {
	case err != nil:
		return nil, "unreachable"
	case lastWord(out) != "ok":
		return nil, "no-admin"
	}
	there := askThere(dir)
	return remediate.Apply(ctx, run, remediate.Options{
		// What was taken back at that computer, only its own whitehat knows.
		Ask: func(id string) string {
			if at, ok := remediate.WasTaken(there.of(ctx, h.Name, run), "control", id); ok {
				return tookBackThere(at)
			}
			return ""
		},
		LogDir: dir, Mode: remediate.ModeAlone, Alone: true, Away: true, Where: h.Name, Now: now,
		Also: c.Rules.AutoAlso, Leave: fix.Leave(dir, h.Name, false),
		Pick: func(c remediate.Control) bool { return (c.Minutes > 3) == updates },
	}), ""
}

// lastWord is the last line of an answer that is not empty.
func lastWord(out string) string {
	last := ""
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			last = l
		}
	}
	return last
}

// awayAllowed says whether whitehat may act alone on other hosts now: the
// charter says so, this is Windows (the catalogue for another Windows host is
// the one a whitehat on Windows carries), and the seal is not broken.
func awayAllowed(dir string, c *charter.Charter) bool {
	return c != nil && c.Rules.RemoteAlone() && remediate.ThisOS() == "windows" && sealGate(dir) == nil
}

// tally counts what a run alone on another host came to, in words.
func tally(host string, results []remediate.Result) (note string, changed, failed int) {
	stuck := 0
	for _, r := range results {
		switch r.State {
		case "fixed":
			changed++
		case "failed":
			failed++
		case "stuck":
			stuck++
		}
	}
	if changed+failed+stuck == 0 {
		return "", 0, 0
	}
	note = fmt.Sprintf("%s: %d put right", host, changed)
	if failed > 0 {
		note += fmt.Sprintf(", %d did not take", failed)
	}
	if stuck > 0 {
		note += fmt.Sprintf(", %d need you", stuck)
	}
	return note, changed, failed
}

// fixAway is the round's step "away" for every other host that is due: the
// quick protections (updates: the updaters). It returns a step for each host
// on which something was changed or did not take; a host where all was well
// leaves no step. After a change, reread reads the host again where the
// charter lets the round read it.
func fixAway(ctx context.Context, dir string, c *charter.Charter, hosts []agent.Host, updates bool, now time.Time, reread func(host string) error) []agent.Step {
	var steps []agent.Step
	for _, ah := range hosts {
		h, ok := c.Host(ah.Name)
		if !ok || !agent.AwayDue(ah, updates, now) {
			continue
		}
		results, why := aloneAway(ctx, dir, c, h, updates, now)
		if err := agent.NoteReach(dir, h.Name, func(r *agent.Reached) {
			if updates {
				r.UpdatesTried = now
			} else {
				r.FixTried = now
			}
			r.FixWhy = why
		}); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat agent: could not note the look at "+h.Name+":", err)
		}
		if why != "" {
			fmt.Fprintf(os.Stderr, "whitehat agent: the protections of %s were not looked at (%s)\n", h.Name, why)
			continue
		}
		for _, r := range results {
			fmt.Fprintf(os.Stderr, "  %s [%s] %s: %s\n", h.Name, r.State, r.ID, feeds.Clean(llm.Clip(r.Detail, 200)))
		}
		note, changed, failed := tally(h.Name, results)
		if note == "" {
			continue
		}
		steps = append(steps, agent.Step{ID: "away", Why: "the charter says remote_fixes: alone", OK: failed == 0, Note: note})
		if changed > 0 && ah.Reads && reread != nil {
			if err := reread(h.Name); err != nil {
				fmt.Fprintln(os.Stderr, "whitehat agent: "+h.Name+" could not be read again after the change:", err)
			}
		}
	}
	return steps
}

// updatesAway is the pass of the standing check for news: the updaters the
// owner ticked, on the other hosts, at most once an hour each host. An update
// may take most of an hour, which the hourly round does not have and this
// program, which keeps running, does.
func updatesAway(ctx context.Context, dir, data string) {
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil || !awayAllowed(dir, c) {
		return
	}
	now := time.Now().UTC()
	st, err := reportState(dir, now)
	if err != nil {
		return
	}
	// Reading a host again assesses, as a round does: it waits for a round
	// that is running, and holds the round's mark while it reads.
	reread := func(host string) error {
		for try := 0; ; try++ {
			release, ok := agent.Lock(dir, time.Now().UTC())
			if ok {
				defer release()
				return readAway(ctx, dir, data, host, "an update was installed there", time.Now().UTC())
			}
			if try == 20 {
				return fmt.Errorf("a round was running for ten minutes; the next round reads it")
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(30 * time.Second):
			}
		}
	}
	for _, s := range fixAway(ctx, dir, c, st.Hosts, true, now, reread) {
		fmt.Fprintf(os.Stderr, "whitehat agent: %s (%s)\n", s.Did(), s.Note)
	}
}

// revive is the round's step "revive": it starts the live watch when that
// has stopped, and the task that acts alone when the charter allows acting
// alone and no run is recorded for more than a day. Only a task that is
// health.Startable is started, and the same one not again within six hours:
// a task that will not stay up is for the owner, and the list says so.
func revive(ctx context.Context, dir string, tasks []health.Task, problems []health.Problem, st agent.State, dry bool, now time.Time) []agent.Step {
	if thisOS != "windows" && !elevated() {
		return nil // only root starts a job there: the hourly look does it
	}
	self, _ := os.Executable()
	want := health.Want(self)
	due := map[string]string{}
	if st.WatchStopped {
		due[health.WatchTask] = "the live watch on this computer has stopped"
	}
	if st.AloneOn && (st.AloneRun.IsZero() || now.Sub(st.AloneRun) > agent.Quiet) {
		due[health.AloneTask] = "the charter lets whitehat act alone and no run is recorded in the last day"
	}
	var steps []agent.Step
	for _, t := range tasks {
		why, ok := due[t.Name]
		if !ok || health.Startable(t, want, dir, problems) != "" || !agent.ReviveDue(dir, t.Name, now) {
			continue
		}
		if dry {
			fmt.Printf("would: start its own task %q, because %s\n", t.Name, why)
			continue
		}
		fmt.Fprintf(os.Stderr, "whitehat agent: starting its own task %q, because %s\n", t.Name, why)
		s := agent.Step{ID: "revive", Why: why, OK: true, Note: t.Name}
		if err := startTask(ctx, t.Name); err != nil {
			s.OK, s.Note = false, t.Name+": "+feeds.Clean(llm.Clip(err.Error(), 160))
		}
		if err := agent.NoteRevived(dir, t.Name, now); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat agent: could not note that it started the task:", err)
		}
		steps = append(steps, s)
	}
	return steps
}
