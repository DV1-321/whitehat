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
	"whitehat/internal/collect"
	"whitehat/internal/feeds"
	"whitehat/internal/fix"
	"whitehat/internal/llm"
	"whitehat/internal/notify"
	"whitehat/internal/remediate"
	"whitehat/internal/report"
)

// Fix first, tell after (charter: finding_fixes: alone).
//
// Without that rule, the built-in fix of a finding waits for the owner's
// press. With it, whitehat applies by itself exactly what "Fix all" would
// apply at one press (report.FixAll): the fixes that can be undone or that
// install an update, of open findings, under the same charter rules. It adds
// no fix and words no command. It leaves, as "Fix all" does, a fix that
// removes something for good, the decoy list, a finding the owner expects and
// one without a built-in fix; and it takes only findings of medium severity
// or worse, the most severe first.
//
// Each kind of fix runs where it has the rights it needs and no more:
//   - admin: what changes this computer, in the hourly task that runs with
//     administrator rights (remediate -apply -auto);
//   - here: what runs as the person on this computer, and what goes to another
//     host over the person's SSH access (only with remote_fixes: alone), in
//     the round.
//
// Every fix is logged as made alone, so the page lists it with Undo beside it,
// and one phone message says how many were made.
// A fix is tried at most agent.MaxTries times for one finding (tries.go).

// alonePlans picks, from everything one press would fix, what this part may
// apply by itself now (fix.Batch.Alone says what whitehat applies alone at
// all, the most severe first).
func alonePlans(b *fix.Batch, c *charter.Charter, part string, elevated bool, tries agent.Tries, now time.Time) []*fix.Plan {
	var out []*fix.Plan
	for _, p := range b.Alone(c) {
		var mine bool
		switch {
		case p.Local && !p.AsYou:
			mine = part == "admin" && elevated
		case p.Local:
			mine = part == "here" && !elevated
		default:
			mine = part == "here"
		}
		if mine && tries.Due(p.Host.Name, p.Finding.Key, now) {
			out = append(out, p)
		}
	}
	return out
}

// aloneDone is what one pass of fixing alone came to.
type aloneDone struct {
	Fixed, Failed int
	Hosts         []string // the other hosts on which something was changed
}

// fixFindings is one pass: part is "admin" or "here" (see above). It does
// nothing unless the charter says finding_fixes: alone and its seal holds.
func fixFindings(ctx context.Context, dir, part string, now time.Time) (d aloneDone) {
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil || !c.Rules.FixesFindings() || sealGate(dir) != nil {
		return d
	}
	b, err := report.FixAll(dir, now)
	if err != nil {
		return d
	}
	read := agent.LoadTries(dir)
	tries := read.Copy()
	open := map[string]bool{}
	for _, p := range b.Do {
		open[agent.TryID(p.Host.Name, p.Finding.Key)] = true
	}
	for _, l := range b.Left {
		open[agent.TryID(l.Finding.Host, l.Finding.Key)] = true
	}
	changed := tries.Keep(open)
	ran := map[string]bool{}
	away := map[string]bool{}
	there := askThere(dir)
	for _, p := range alonePlans(b, c, part, collect.Elevated(), tries, now) {
		q, took := there.without(ctx, p, allRun)
		if q = q.Fresh(ran); len(q.Steps) == 0 {
			if !took.IsZero() {
				fmt.Fprintf(os.Stderr, "whitehat: %s (%s) is left as it is: %s\n", p.Finding.Title, p.Host.Name, tookBackThere(took))
			}
			continue
		}
		fmt.Fprintf(os.Stderr, "whitehat: fixing by itself, because the charter says finding_fixes: alone: %s (%s, %s)\n", p.Finding.Title, p.Host.Name, p.Finding.Severity)
		results, err := q.Apply(ctx, fix.Options{LogDir: dir, Now: now, Run: allRun, Mode: remediate.ModeAlone})
		if err != nil {
			said := feeds.Clean(llm.Clip(plainError(err), 300))
			fmt.Fprintln(os.Stderr, "  "+said)
			tries.Tried(p.Host.Name, p.Finding.Key, now, said)
			changed = true
			d.Failed++
			continue
		}
		fmt.Fprint(os.Stderr, fix.Lines(results))
		made := false
		for _, r := range results {
			made = made || r.State == "fixed"
		}
		// A fix that found everything already fine is no try: the log now says
		// so, and the finding leaves the open ones with the next reading.
		if made || !allFine(results) {
			tries.Tried(p.Host.Name, p.Finding.Key, now, answered(results))
			changed = true
		}
		switch {
		case !fineOrHeld(results):
			d.Failed++
		case made:
			d.Fixed++
			if !p.Local && !away[p.Host.Name] {
				away[p.Host.Name] = true
				d.Hosts = append(d.Hosts, p.Host.Name)
			}
		}
	}
	if changed {
		if err := tries.SaveOver(dir, read); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat: could not note what it tried to fix by itself:", err)
		}
	}
	if d.Fixed > 0 {
		tellAway(ctx, dir, notify.FixedAlone, d.Fixed)
	}
	return d
}

// fineOrHeld reports whether every step found the computer fine, made it so,
// or left what it found alone on purpose (remediate.Held, such as OpenSSH over
// SSH, or a fix taken back a moment ago). Such a fix is noted as tried, so that it waits before the next try,
// but it did not fail.
func fineOrHeld(results []remediate.Result) bool {
	for _, r := range results {
		if r.State != "fixed" && r.State != "ok" && r.State != "left" && r.State != remediate.Held {
			return false
		}
	}
	return len(results) > 0
}

// answered is what a fix's steps answered, on one line, for the note of what
// whitehat tried (the overview shows it on the finding).
func answered(results []remediate.Result) string {
	return feeds.Clean(llm.Clip(strings.Join(strings.Fields(fix.Lines(results)), " "), 500))
}

// fixStep is the round's step "fix": the part "here" of fixing alone, and a
// fresh read of each other host on which something was changed.
func fixStep(ctx context.Context, dir string, now time.Time, reread func(host string) error) (agent.Step, bool) {
	d := fixFindings(ctx, dir, "here", now)
	if d.Fixed+d.Failed == 0 {
		return agent.Step{}, false
	}
	for _, h := range d.Hosts {
		if reread == nil {
			break
		}
		if err := reread(h); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat agent: "+h+" could not be read again after the fix:", err)
		}
	}
	note := fmt.Sprintf("%d fixed", d.Fixed)
	if d.Failed > 0 {
		note += fmt.Sprintf(", %d did not take and will be tried again", d.Failed)
	}
	return agent.Step{ID: "fix", Why: "the charter says finding_fixes: alone", OK: d.Failed == 0, Note: note}, true
}
