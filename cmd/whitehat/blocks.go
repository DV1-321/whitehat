package main

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/contain"
	"whitehat/internal/fix"
	"whitehat/internal/remediate"
)

// The blocks of single addresses that no finding's fix made: those of the
// live watch (containment: auto), and those of "whitehat contain". Each is in
// whitehat's log of changes like any other fix, so that Undo on the page
// takes it off, and so that what the owner took off the watch does not put
// back.

// autoBlockFor is how long a block the watch makes by itself lasts. Lists
// change; a person can make it last by blocking the address, or pressing Fix
// this on its finding.
const autoBlockFor = 7 * 24 * time.Hour

// What changes the firewall; tests put their own here.
var (
	blockAddress = contain.Block
	endBlocks    = contain.Expire
)

// blockAlone blocks one address the live watch found on why, a list of known
// attacker addresses, when the charter says containment: auto. It returns
// what was done, for the record.
func blockAlone(ctx context.Context, env string, a netip.Addr, why string, elevated bool) string {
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
	host := fix.LocalHost(env, c, now)
	if at, ok := remediate.LoadUndone(env).Leaves(true, host, remediate.BlockKind, a.String()); ok {
		return "not blocked: you took the block of this address back on " + at.Local().Format("2006-01-02") + ". Fix this on its finding blocks it again"
	}
	// Blocks of a week ago are taken off first, so the list of blocks does
	// not fill up with old ones.
	endDue(ctx, env, now)
	st, err := blockAddress(ctx, env, a, contain.Options{Never: neverBlock(c), For: autoBlockFor}, now)
	if err != nil {
		return "not blocked: " + strings.TrimSpace(err.Error())
	}
	until := blockedUntil(st, a)
	if !st.Already {
		detail := "it is on " + why + "; blocked in both directions"
		if !until.IsZero() {
			detail += " until " + until.UTC().Format("2006-01-02 15:04 UTC")
		}
		remediate.LogBlock(env, now, a.String(), host, detail, remediate.ModeAlone, until)
	}
	evidence(env, "contain", map[string]string{"action": "block", "address": a.String(), "by": "the live watch", "already": fmt.Sprint(st.Already)}, []string{filepath.Join(env, contain.FileName)})
	return "blocked " + a.String() + " at this computer's firewall for 7 days (to undo it: Activity on whitehat's page, or whitehat contain -undo " + a.String() + ")"
}

// blockedUntil is when the block of a ends by itself, as the record has it
// now; the zero time: when somebody takes it off.
func blockedUntil(st contain.State, a netip.Addr) time.Time {
	for _, e := range st.Blocks {
		if e.Address == a.String() && e.Until != nil {
			return *e.Until
		}
	}
	return time.Time{}
}

// endDue takes off the blocks whose time is up and notes each. The hourly
// task runs it, and the watch before it makes a block. It needs administrator
// rights.
func endDue(ctx context.Context, env string, now time.Time) ([]netip.Addr, error) {
	gone, err := endBlocks(ctx, env, nil, now, func(a netip.Addr) bool { return remediate.BlockMayEnd(env, a.String(), now) })
	host := thisHost(env, now)
	for _, a := range gone {
		remediate.LogBlockEnded(env, now, a.String(), host)
		evidence(env, "contain", map[string]string{"action": "expire", "address": a.String()}, nil)
	}
	return gone, err
}

// thisHost is the charter's name of this computer, or "".
func thisHost(env string, now time.Time) string {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return ""
	}
	return fix.LocalHost(env, c, now)
}
