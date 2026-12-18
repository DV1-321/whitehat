package fix

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/contain"
	"whitehat/internal/locker"
	"whitehat/internal/remediate"
	"whitehat/internal/seal"
)

// Fixes that whitehat does with its own code, not with a command of the
// catalogue (internal/remediate): blocking one address at this computer's
// firewall (internal/contain). What keeps them narrow:
//   - they run on the computer whitehat runs on, never over SSH;
//   - each needs its own charter rule, besides auto_actions;
//   - each shows what it would do and waits for a second press (AsksFirst), so
//     "Fix all" and a run alone never do one;
//   - each is logged as a targeted fix is, and "whitehat fix -undo -key"
//     reverses it; each is also written to the evidence record.

// Native is one such fix.
type Native struct {
	ID    string
	Title string // with %s for the target
	Does  string
	Valid *regexp.Regexp
	// Minutes is how long it may take.
	Minutes int
	// Allowed says why the charter or the seal does not allow it now; "" when
	// they do.
	Allowed func(env string, c *charter.Charter) string
	// Check says whether there is anything to do: "ok" (no), "bad" (yes) or
	// "skip" (it cannot be done), with words.
	Check func(ctx context.Context, env string, c *charter.Charter, target string) (state, detail string)
	// Fix does it, and says what was there before, for Undo.
	Fix func(ctx context.Context, env string, c *charter.Charter, target string, now time.Time) (was, detail string, err error)
	// Undo puts back what was there before.
	Undo func(ctx context.Context, env, target, was string, now time.Time) error
}

var ipv4Re = regexp.MustCompile(`^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$`)

// What the native fixes call; tests put their own here.
var (
	containBlock  = contain.Block
	containUndo   = contain.Undo
	containStatus = func(ctx context.Context, env string) (contain.State, error) { return contain.Status(ctx, env, nil) }
	sealProblem   = func(env string) string {
		if st := seal.Check(env); st.Tripped() {
			if _, ok := seal.SealedCharter(env); !ok {
				return "The seal on the charter is broken (" + st.Why() + "), so whitehat changes nothing. If the change was yours, seal again: whitehat seal -env <this folder>"
			}
		}
		return ""
	}
	writeEvidence = func(env, kind string, facts map[string]string, now time.Time) {
		locker.Append(env, kind, facts, nil, now)
	}
)

// Natives is the whole list.
var Natives = []Native{
	{
		ID:      "block-address",
		Title:   "Block %s at this computer's firewall, in both directions",
		Does:    "It adds two firewall rules of whitehat's own that stop this computer from talking to that one address, until you take them off (whitehat contain -undo, or Undo on the page). Nothing else is blocked.",
		Valid:   ipv4Re,
		Minutes: 5,
		Allowed: func(env string, c *charter.Charter) string {
			if !c.Rules.ContainAllowed() {
				return "The charter does not let whitehat block an address. To allow it when you ask, add this row to the Rules table of CHARTER.md (only you edit the charter):\n    | containment | allowed |"
			}
			return sealProblem(env)
		},
		Check: func(ctx context.Context, env string, c *charter.Charter, target string) (string, string) {
			a, _ := netip.ParseAddr(target)
			for _, p := range neverBlock(c) {
				if p.Contains(a) {
					return "skip", target + " is the address of a host in your charter, and whitehat never blocks one"
				}
			}
			st, err := containStatus(ctx, env)
			if err != nil {
				return "bad", "whether it is blocked could not be read: " + err.Error()
			}
			for _, e := range st.Blocks {
				if e.Address == a.String() && e.Confirmed {
					return "ok", target + " is blocked already"
				}
			}
			return "bad", target + " is not blocked"
		},
		Fix: func(ctx context.Context, env string, c *charter.Charter, target string, now time.Time) (string, string, error) {
			a, _ := netip.ParseAddr(target)
			st, err := containBlock(ctx, env, a, contain.Options{Never: neverBlock(c)}, now)
			if err != nil {
				return "", "", err
			}
			writeEvidence(env, "contain", map[string]string{"action": "block", "address": a.String(), "by": "Fix this", "already": fmt.Sprint(st.Already)}, now)
			return "unblocked", "blocked in both directions until you take it off", nil
		},
		Undo: func(ctx context.Context, env, target, _ string, now time.Time) error {
			a, err := netip.ParseAddr(target)
			if err != nil {
				return err
			}
			if _, err := containUndo(ctx, env, &a, nil, now); err != nil {
				return err
			}
			writeEvidence(env, "contain", map[string]string{"action": "undo", "address": a.String(), "by": "Fix this, undo"}, now)
			return nil
		},
	},
}

// NativeByID returns one native fix.
func NativeByID(id string) (Native, bool) {
	for _, n := range Natives {
		if n.ID == id {
			return n, true
		}
	}
	return Native{}, false
}

// IsNative says whether a fix of this kind is one of whitehat's own code.
func IsNative(kind string) bool {
	_, ok := NativeByID(kind)
	return ok
}

// neverBlock is every address the charter gives a host: whitehat never
// blocks one of the owner's own computers.
func neverBlock(c *charter.Charter) []netip.Prefix {
	var out []netip.Prefix
	for _, h := range c.Hosts {
		if a, err := netip.ParseAddr(h.Address); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// native is the plan's part for its native steps: why they cannot run now,
// or "".
func (p *Plan) nativeBlocked() string {
	for _, s := range p.Steps {
		n, ok := NativeByID(s.Kind)
		if !ok {
			continue
		}
		if !p.Local {
			return "This is done on " + p.Host.Name + " itself: open whitehat's page there and press Fix this on this finding."
		}
		if why := n.Allowed(p.env, p.Charter); why != "" {
			return why
		}
	}
	return ""
}

// hasNative says whether any step is a native fix.
func (p *Plan) hasNative() bool {
	for _, s := range p.Steps {
		if IsNative(s.Kind) {
			return true
		}
	}
	return false
}

// applyNative carries out one native step: it checks, does it, and logs it as
// a targeted fix is logged.
func (p *Plan) applyNative(ctx context.Context, n Native, s Step, opt Options) remediate.Result {
	r := remediate.Result{Control: remediate.Control{ID: s.Kind, Title: s.Title}}
	env := opt.LogDir
	if why := n.Allowed(env, p.Charter); why != "" {
		r.State, r.Detail = "skip", why
		return r
	}
	state, detail := n.Check(ctx, env, p.Charter, s.Target)
	if state != "bad" {
		r.State, r.Detail = state, detail
		if state == "ok" {
			remediate.LogFix(opt.LogDir, opt.Now, s.Kind, s.Target, p.Host.Name, "", "already", detail, opt.mode())
		}
		return r
	}
	was, done, err := n.Fix(ctx, env, p.Charter, s.Target, opt.Now)
	if err != nil {
		r.State, r.Detail = "failed", detail+"; it did not work: "+err.Error()
	} else {
		r.State, r.Detail = "fixed", "was: "+detail+"; now: "+done
	}
	remediate.LogFix(opt.LogDir, opt.Now, s.Kind, s.Target, p.Host.Name, was, r.State, r.Detail, opt.mode())
	return r
}

// undoNative reverses one native step that the log shows whitehat made.
func (p *Plan) undoNative(ctx context.Context, n Native, s Step, opt Options) error {
	was, ok := remediate.LastFix(opt.LogDir, s.Kind, s.Target, p.Host.Name)
	if !ok {
		return fmt.Errorf("the log in %s does not show that whitehat made that change on %s, so there is nothing of its own to undo", opt.LogDir, p.Host.Name)
	}
	err := n.Undo(ctx, opt.LogDir, s.Target, was, opt.Now)
	outcome := "undone"
	if err != nil {
		outcome = "undo failed"
	}
	remediate.LogUndo(opt.LogDir, opt.Now, s.Kind, s.Target, p.Host.Name, outcome)
	return err
}
