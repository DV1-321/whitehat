package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/contain"
	"whitehat/internal/fix"
	"whitehat/internal/hostname"
	"whitehat/internal/remediate"
)

// The live watch blocks a listed address by itself. That is in the log like
// any other fix, so the page can take it back; what the owner took back the
// watch does not block again, and what ended by itself it does.
func TestBlockAlone(t *testing.T) {
	d, e, pr, el := remediate.OwnDir, remediate.OwnEnsure, remediate.OwnProblem, remediate.Elevated
	oldBlock, oldEnd := blockAddress, endBlocks
	defer func() {
		remediate.OwnDir, remediate.OwnEnsure, remediate.OwnProblem, remediate.Elevated = d, e, pr, el
		blockAddress, endBlocks = oldBlock, oldEnd
	}()
	admin := t.TempDir()
	remediate.OwnDir, remediate.OwnEnsure = func() string { return admin }, func(string) error { return nil }
	remediate.OwnProblem, remediate.Elevated = func(string) string { return "" }, func() bool { return true }

	home := hostname.Own()
	if home == "" {
		t.Skip("no computer name")
	}
	env := t.TempDir()
	charterFor := func(rule string) {
		os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| "+home+" | windows | high |\n\n"+
			"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| containment | "+rule+" |\n"), 0o640)
	}
	charterFor("auto")
	a := netip.MustParseAddr("11.2.3.4")
	ctx := context.Background()

	// The firewall, and the record next to it, which says when a block ends.
	blocked := map[netip.Addr]time.Time{}
	blockAddress = func(_ context.Context, _ string, a netip.Addr, opt contain.Options, now time.Time) (contain.State, error) {
		until, already := blocked[a]
		if !already {
			until = now.Add(opt.For)
			blocked[a] = until
		}
		return contain.State{Already: already, Blocks: []contain.Entry{{Address: a.String(), Confirmed: true, Until: &until}}}, nil
	}
	endBlocks = func(_ context.Context, _ string, _ contain.System, now time.Time, may func(netip.Addr) bool) ([]netip.Addr, error) {
		var gone []netip.Addr
		for a, until := range blocked {
			if !now.Before(until) && may(a) {
				delete(blocked, a)
				gone = append(gone, a)
			}
		}
		return gone, nil
	}
	alone := func() string { return blockAlone(ctx, env, a, "a list of botnet command servers", true) }

	charterFor("allowed")
	if s := alone(); !strings.HasPrefix(s, "not blocked: the charter says") || len(blocked) != 0 {
		t.Fatalf("containment: allowed: %s", s)
	}
	charterFor("auto")
	if s := alone(); !strings.HasPrefix(s, "blocked 11.2.3.4 ") || len(blocked) != 1 {
		t.Fatalf("not blocked: %s", s)
	}
	list := fix.ToTakeBack(env, home)
	if len(list) != 1 || list[0].Plan == nil || !list[0].Alone || list[0].Until.Sub(list[0].At) != autoBlockFor {
		t.Fatalf("not among what there is to take back: %+v", list)
	}
	if acts := remediate.Alone(env, time.Time{}); len(acts) != 1 || !strings.Contains(acts[0].Detail, "a list of botnet command servers; blocked in both directions until ") {
		t.Errorf("what whitehat did by itself: %+v", acts)
	}
	// Still in touch and blocked already: nothing new to tell.
	alone()
	if acts := remediate.Alone(env, time.Time{}); len(acts) != 1 {
		t.Errorf("a block that was there is told again: %+v", acts)
	}

	// Taken back: the watch leaves the address alone until it is blocked again.
	now := time.Now().UTC()
	remediate.LogUndo(env, now, remediate.BlockKind, a.String(), home, "undone")
	delete(blocked, a)
	if s := alone(); !strings.Contains(s, "you took the block of this address back") || len(blocked) != 0 {
		t.Errorf("taken back, and then: %s", s)
	}

	// Two blocks of the owner's: the time of one is up; the other has an hour
	// left, whatever the record says, which others can write.
	b := netip.MustParseAddr("11.2.3.5")
	remediate.LogBlock(env, now.Add(-48*time.Hour), b.String(), home, "", "asked", now.Add(-time.Hour))
	remediate.LogBlock(env, now.Add(time.Second), a.String(), home, "", "asked", now.Add(time.Hour))
	blocked[a], blocked[b] = now.Add(-time.Minute), now.Add(-time.Hour)
	gone, err := endDue(ctx, env, now)
	if err != nil || len(gone) != 1 || gone[0] != b {
		t.Fatalf("ended %v (%v), want only %v", gone, err, b)
	}
	if _, ok := remediate.LoadUndone(env).Leaves(true, home, remediate.BlockKind, b.String()); ok {
		t.Error("a block whose time was up counts as taken back")
	}
	if s := blockAlone(ctx, env, b, "a list", true); !strings.HasPrefix(s, "blocked 11.2.3.5 ") {
		t.Errorf("in touch again after its block ended: %s", s)
	}
}
