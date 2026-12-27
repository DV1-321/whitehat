package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/agent"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/contain"
	"whitehat/internal/feeds"
	"whitehat/internal/fix"
	"whitehat/internal/llm"
	"whitehat/internal/notify"
	"whitehat/internal/remediate"
	"whitehat/internal/report"
	"whitehat/internal/snapshot"
	portuse "whitehat/internal/usage"
	"whitehat/internal/watch"
)

// watchPortUse lets the live watch keep the record of which listening ports
// other computers use, and who is an administrator (internal/usage). The
// record is kept where only administrators can change it, since whitehat may
// close a port by itself on the strength of it; a watch without
// administrator rights keeps none.
func watchPortUse(opt *watch.Options, host string, elevated bool) {
	dir := admindir.Dir()
	if !elevated || dir == "" || opt.DryRun {
		return
	}
	if err := admindir.Ensure(dir); err != nil {
		fmt.Println("whitehat watch: the record of which ports are used cannot be kept:", err)
		return
	}
	l, err := portuse.Load(dir)
	if err != nil {
		fmt.Println("whitehat watch: the record of which ports are used could not be read, and starts again:", err)
	}
	if l == nil || !strings.EqualFold(l.Host, host) {
		l = portuse.New(host)
	}
	var saved time.Time
	failed := false
	opt.Tally = func(s *snapshot.Snapshot, now time.Time) {
		if !l.Tally(s, now) && now.Sub(saved) < portuse.SaveEvery {
			return
		}
		if err := l.Save(dir); err != nil {
			if !failed {
				fmt.Println("whitehat watch: the record of which ports are used could not be written:", err)
			}
			failed = true
			return
		}
		saved, failed = now, false
	}
}

// portUse is what the assessment needs to find ports and administrators
// nobody uses: the live watch's record, when it is this computer's, and the
// ports whitehat closed here (from the firewall, or else from its log).
func portUse(ctx context.Context, env string, c *charter.Charter, now time.Time) (*portuse.Ledger, []int) {
	l, err := portuse.Load(admindir.Dir())
	if err != nil {
		fmt.Fprintln(os.Stderr, "the live watch's record of which ports are used:", err)
		return nil, nil
	}
	local := fix.LocalHost(env, c, now)
	if l == nil || local == "" || !strings.EqualFold(l.Host, local) || len(l.Ports) == 0 {
		return l, nil
	}
	if list, err := contain.ClosedPorts(ctx); err == nil {
		return l, list
	}
	var closed []int
	for _, p := range l.Ports {
		if _, ok := remediate.LastFix(env, "port-close", "tcp/"+strconv.Itoa(p.Port), local); ok {
			closed = append(closed, p.Port)
		}
	}
	return l, closed
}

// closeUnused closes, by itself, the ports of this computer that nobody used
// for 30 days, when the charter says unused_ports: close (with auto_actions:
// safe): what a press of Fix this on each such finding would do, and Undo
// reverses it the same way. It runs in the hourly task, which has
// administrator rights. Before each port it reads the live watch's record
// again: a port somebody connected to since the last assessment stays open.
func closeUnused(ctx context.Context, env string, now time.Time) (fixed, failed int) {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil || !c.Rules.ClosesUnused() || sealGate(env) != nil || !collect.Elevated() {
		return 0, 0
	}
	dir := admindir.Dir()
	if dir == "" || admindir.Problem(filepath.Join(dir, portuse.Name)) != "" {
		return 0, 0 // a record somebody else could have written is not acted on
	}
	l, err := portuse.Load(dir)
	local := fix.LocalHost(env, c, now)
	if err != nil || l == nil || local == "" || !strings.EqualFold(l.Host, local) || now.Sub(l.At) > time.Hour {
		return 0, 0
	}
	findings, err := fix.Latest(env)
	if err != nil {
		return 0, 0
	}
	notOpen := report.NotOpen(env, findings, now)
	read := agent.LoadTries(env)
	tries := read.Copy()
	undone := remediate.LoadUndone(env)
	changed := false
	prefix := "unused/" + local + "/port-tcp-"
	for _, f := range findings {
		if !strings.HasPrefix(f.Key, prefix) || notOpen(f) != "" || !tries.Due(local, f.Key, now) {
			continue
		}
		port, err := strconv.Atoi(strings.TrimPrefix(f.Key, prefix))
		if err != nil || !stillUnused(l, port, now) {
			continue
		}
		p, err := fix.For(env, f.Key, local)
		if err != nil || !p.MayAlone() {
			continue
		}
		if _, all := p.TakenBack(undone); all {
			continue // the owner opened it again: it stays so
		}
		fmt.Fprintf(os.Stderr, "whitehat: closing port %d to other computers by itself, because the charter says unused_ports: close: nobody connected to it for 30 days\n", port)
		results, err := p.Apply(ctx, fix.Options{LogDir: env, Now: now, Mode: remediate.ModeAlone})
		said := answered(results)
		if err != nil {
			said = feeds.Clean(llm.Clip(plainError(err), 300))
		}
		tries.Tried(local, f.Key, now, said)
		changed = true
		if err != nil || !allFine(results) {
			failed++
			continue
		}
		fmt.Fprint(os.Stderr, fix.Lines(results))
		for _, r := range results {
			if r.State == "fixed" {
				fixed++
			}
		}
	}
	if changed {
		if err := tries.SaveOver(env, read); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat: could not note which ports it tried to close:", err)
		}
	}
	if fixed > 0 {
		tellAway(ctx, env, notify.FixedAlone, fixed)
	}
	return fixed, failed
}

// putBack has this computer's firewall as whitehat's own changes to it say:
// a block whose time is up comes off, and the address blocks and closed ports
// that the firewall lost at a restart (Linux and macOS; Windows keeps its
// rules) are made again: see contain.Restore. It runs in the hourly task, which also starts
// three minutes after the computer does.
func putBack(ctx context.Context, env string, now time.Time) {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil || !collect.Elevated() {
		return
	}
	gone, err := endDue(ctx, env, now)
	for _, a := range gone {
		fmt.Printf("The block on %s was due and is off.\n", a)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: taking off the blocks whose time is up:", plainError(err))
	}
	done, err := contain.Restore(ctx, env, contain.Options{Never: neverBlock(c)}, now)
	for _, a := range done.Blocks {
		fmt.Printf("The block on %s was lost when this computer restarted; it is back.\n", a)
		evidence(env, "contain", map[string]string{"action": "put back after a restart", "address": a.String()}, []string{filepath.Join(env, contain.FileName)})
	}
	for _, p := range done.Ports {
		fmt.Printf("Port %d was open again after this computer restarted; it is closed to other computers again.\n", p)
		evidence(env, "ports", map[string]string{"action": "closed again after a restart", "port": strconv.Itoa(p), "rule": contain.PortRuleName(p)}, nil)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: putting back what the firewall lost at a restart:", plainError(err))
	}
}

// stillUnused says whether the live watch's record still shows no connection
// to the port from another computer for 30 days.
func stillUnused(l *portuse.Ledger, port int, now time.Time) bool {
	p, ok := l.Find(port)
	return ok && now.Sub(p.First) >= 30*24*time.Hour && (p.Used.IsZero() || now.Sub(p.Used) >= 30*24*time.Hour)
}
