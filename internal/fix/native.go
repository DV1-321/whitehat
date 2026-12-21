package fix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/contain"
	"whitehat/internal/locker"
	"whitehat/internal/remediate"
	"whitehat/internal/router"
	"whitehat/internal/seal"
	"whitehat/internal/upnp"
)

// Fixes that whitehat does with its own code, not with a command of the
// catalogue (internal/remediate): blocking one address at this computer's
// firewall (internal/contain), and removing one forward from the home router
// (internal/router). What keeps them narrow:
//   - they run on the computer whitehat runs on, never over SSH;
//   - one that changes what this computer may reach needs its own charter
//     rule, besides auto_actions; removing a forward only takes a way in away,
//     so the press is enough there;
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
	// AsYou: it needs no administrator rights and works on every system, so
	// the page runs it as the person, without a prompt.
	AsYou bool
	// First says why Fix all and acting alone leave it to a press.
	First string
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
	// OS lists the systems ("windows", "linux", "darwin") it works on; nil:
	// Windows only.
	OS []string
	// Alone says whether the charter lets whitehat do it to target by itself,
	// without a press; nil: never.
	Alone func(c *charter.Charter, target string) bool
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
		First:   "its fix changes what this computer may reach, so whitehat shows it first: press Fix this on the finding",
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
	{
		ID:      "router-close",
		Title:   "Ask the home router to stop forwarding %s from the internet",
		Does:    "It asks the router, over UPnP from this computer, to remove that one forward, reads the router's list again to see that it is gone, and keeps what the forward was so that Undo can ask the router to put it back. Nothing else on the router is changed, and no password is needed or kept.",
		Valid:   forwardRe,
		Minutes: 2,
		AsYou:   true,
		First:   "its fix changes the home router, so whitehat shows it first: press Fix this on the finding",
		Allowed: func(string, *charter.Charter) string { return "" },
		Check: func(ctx context.Context, _ string, _ *charter.Charter, target string) (string, string) {
			_, found, err := routerForwards(ctx, target)
			switch {
			case errors.Is(err, upnp.ErrNoRouter):
				return "ok", "no router at home answers for UPnP any more, so nothing is forwarded through it"
			case err != nil:
				return "skip", "the home router could not be asked: " + err.Error()
			case len(found) == 0:
				return "ok", "the home router no longer forwards " + forwardWords(target)
			}
			return "bad", "the home router forwards " + forwardWords(target) + " to " + found[0].InternalClient + " port " + strconv.Itoa(found[0].InternalPort)
		},
		Fix: func(ctx context.Context, env string, _ *charter.Charter, target string, now time.Time) (string, string, error) {
			rt, found, err := routerForwards(ctx, target)
			if err != nil {
				return "", "", err
			}
			was, err := json.Marshal(found)
			if err != nil {
				return "", "", err
			}
			for _, f := range found {
				if err := rt.Close(ctx, f); err != nil {
					return string(was), "", fmt.Errorf("the router refused to remove it: %w", err)
				}
			}
			keepRouter(ctx, env, now)
			if _, left, err := routerForwards(ctx, target); err == nil && len(left) > 0 {
				return string(was), "", fmt.Errorf("the router said yes but still lists it; some routers take forwards back only from their own settings page")
			}
			writeEvidence(env, "router", map[string]string{"action": "close", "forward": target, "by": "Fix this"}, now)
			return string(was), "the router no longer forwards it", nil
		},
		Undo: func(ctx context.Context, env, target, was string, now time.Time) error {
			var list []upnp.Forward
			if err := json.Unmarshal([]byte(was), &list); err != nil || len(list) == 0 {
				return fmt.Errorf("the log does not say what the forward was, so it cannot be put back")
			}
			rt, err := routerDiscover(ctx)
			if err != nil {
				return err
			}
			for _, f := range list {
				if fmt.Sprintf("%s/%d", strings.ToLower(f.Protocol), f.ExternalPort) != target {
					return fmt.Errorf("the log's record of the forward does not match %s", target)
				}
				if err := rt.Reopen(ctx, f); err != nil {
					return fmt.Errorf("the router refused to put it back: %w", err)
				}
			}
			keepRouter(ctx, env, now)
			writeEvidence(env, "router", map[string]string{"action": "reopen", "forward": target, "by": "Fix this, undo"}, now)
			return nil
		},
	},
}

// forwardRe is a forward as a fix names it: protocol/port on the internet side.
var forwardRe = regexp.MustCompile(`^(tcp|udp)/([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$`)

// routerDiscover finds the home router; tests put their own here.
var routerDiscover = router.Discover

// routerForwards asks the router for the forwards target names.
func routerForwards(ctx context.Context, target string) (router.Router, []upnp.Forward, error) {
	proto, p, _ := strings.Cut(target, "/")
	port, err := strconv.Atoi(p)
	if err != nil || !forwardRe.MatchString(target) {
		return nil, nil, fmt.Errorf("%q does not name a forward", target)
	}
	rt, err := routerDiscover(ctx)
	if err != nil {
		return nil, nil, err
	}
	list, _, err := rt.Forwards(ctx)
	if err != nil && len(list) == 0 {
		return nil, nil, err
	}
	return rt, router.Find(list, proto, port), nil
}

// keepRouter reads the router again and keeps the answer, so the overview
// shows what is there now and not what was there before the press.
func keepRouter(ctx context.Context, env string, now time.Time) {
	host := ""
	if kept, ok := router.Load(env); ok {
		host = kept.Host
	}
	router.Save(env, router.Read(ctx, host, now))
}

// forwardWords says tcp/3389 as "TCP port 3389".
func forwardWords(target string) string {
	proto, port, _ := strings.Cut(target, "/")
	return strings.ToUpper(proto) + " port " + port
}

// nativeFirst says why Fix all leaves the plan's native step to a press.
func (p *Plan) nativeFirst() string {
	for _, s := range p.Steps {
		if n, ok := NativeByID(s.Kind); ok && n.First != "" {
			return n.First
		}
	}
	return "whitehat shows its fix first: press Fix this on the finding"
}

// RunsAnywhere says whether every step is a native fix that needs no
// administrator rights: such a plan runs on every system, with or without
// those rights.
func (p *Plan) RunsAnywhere() bool {
	for _, s := range p.Steps {
		if n, ok := NativeByID(s.Kind); !ok || !n.AsYou {
			return false
		}
	}
	return len(p.Steps) > 0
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

// nativeTitle names a native fix for what reads the log (remediate.Fixes,
// remediate.Alone), which cannot know this package. The log is a file on
// disk: a target the fix would not take is not named.
func nativeTitle(kind, target string) (string, bool) {
	n, ok := NativeByID(kind)
	if !ok || n.Valid == nil || !n.Valid.MatchString(target) {
		return "", false
	}
	return fmt.Sprintf(n.Title, target), true
}

func init() { remediate.NativeTitle = nativeTitle }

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
			remediate.LogFix(opt.LogDir, opt.Now, s.Kind, s.Target, p.Host.Name, "", "already", detail, opt.mode(), p.Finding.Key)
		}
		return r
	}
	was, done, err := n.Fix(ctx, env, p.Charter, s.Target, opt.Now)
	if err != nil {
		r.State, r.Detail = "failed", detail+"; it did not work: "+err.Error()
	} else {
		r.State, r.Detail = "fixed", "was: "+detail+"; now: "+done
	}
	remediate.LogFix(opt.LogDir, opt.Now, s.Kind, s.Target, p.Host.Name, was, r.State, r.Detail, opt.mode(), p.Finding.Key)
	return r
}

// undoNative reverses one native step that the log shows whitehat made.
func (p *Plan) undoNative(ctx context.Context, n Native, s Step, opt Options) error {
	was, ok := remediate.LastFix(opt.LogDir, s.Kind, s.Target, p.Host.Name)
	if !ok {
		return fmt.Errorf("%s does not show that whitehat made that change on %s, so there is nothing of its own to undo", remediate.LogWords, p.Host.Name)
	}
	err := n.Undo(ctx, opt.LogDir, s.Target, was, opt.Now)
	outcome := "undone"
	if err != nil {
		outcome = "undo failed"
	}
	remediate.LogUndo(opt.LogDir, opt.Now, s.Kind, s.Target, p.Host.Name, outcome)
	return err
}
