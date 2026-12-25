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
	// Left, for a fix that keeps its own note of what it changed, gives what
	// that note says is still to put back, in the form Undo takes; false when
	// nothing is. It is what lets Undo reverse a fix that only did part, and
	// finish an undo that only put part back: the log calls both failed, and
	// offers nothing to undo after either. nil: the log alone says.
	Left func(env, target string) (was string, ok bool)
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
				return "The charter does not let whitehat block an address. To allow it when you ask, run:\n    whitehat alone -rules containment=allowed"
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
			return routerClose(ctx, env, target, now)
		},
		Undo: routerReopen,
		Left: func(env, target string) (string, bool) {
			list := router.Closed(env, target)
			if len(list) == 0 {
				return "", false
			}
			b, err := json.Marshal(list)
			return string(b), err == nil
		},
	},
}

// partDone is the error of a fix or an undo that did part of what it was
// asked and could not do the rest. What it did stays done, and is kept so
// that it can still be reversed, or finished, later.
type partDone struct{ words string }

func (e *partDone) Error() string { return e.words }

// routerClose asks the router to remove every forward target names. The
// router takes them one at a time, so some may go and others stay: whitehat's
// note (router.Closed) is written after each one that went, and what the
// router still lists afterwards is taken out of it again. The note, and the
// "was" given back for the log, therefore say exactly what was removed,
// however far this got, and Undo puts back that and nothing else.
func routerClose(ctx context.Context, env, target string, now time.Time) (string, string, error) {
	rt, found, err := routerForwards(ctx, target)
	if err != nil {
		return "", "", err
	}
	// The note is written once before the router is asked anything: a forward
	// removed with no note of what it was could not be put back.
	// What the router lists now is not removed, whatever an older note says.
	note := router.Closed(env, target)
	for _, f := range found {
		note = withoutForward(note, f)
	}
	if err := router.KeepClosed(env, target, note); err != nil {
		return "", "", fmt.Errorf("whitehat could not write down what it is about to remove (%v), so it asked the router for nothing", err)
	}
	var closed []upnp.Forward
	var open []string // each forward that stays, and why
	var noteErr error
	for _, f := range found {
		if noteErr != nil || ctx.Err() != nil {
			open = append(open, forwardFrom(f)+": the router was not asked")
			continue
		}
		if err := rt.Close(ctx, f); err != nil {
			open = append(open, forwardFrom(f)+": "+err.Error())
			continue
		}
		closed = append(closed, f)
		note = withForward(note, f)
		noteErr = router.KeepClosed(env, target, note)
	}
	keepRouter(ctx, env, now)
	// A router may say yes and keep the forward: what it still lists was not
	// removed, so it is not Undo's to put back.
	if _, left, err := routerForwards(ctx, target); err == nil && len(left) > 0 {
		var gone []upnp.Forward
		for _, f := range closed {
			if hasForward(left, f) {
				open = append(open, forwardFrom(f)+": the router said yes but still lists it")
				note = withoutForward(note, f)
				continue
			}
			gone = append(gone, f)
		}
		if len(gone) != len(closed) {
			closed = gone
			if err := router.KeepClosed(env, target, note); err != nil && noteErr == nil {
				noteErr = err
			}
		}
	}
	was := ""
	if len(closed) > 0 {
		b, err := json.Marshal(closed)
		if err != nil {
			return "", "", err
		}
		was = string(b)
		writeEvidence(env, "router", map[string]string{"action": "close", "forward": target, "by": "Fix this",
			"removed": strconv.Itoa(len(closed)), "of": strconv.Itoa(len(found))}, now)
	}
	if noteErr != nil {
		// The log still gets what was removed ("was"), but Undo reads the note.
		return was, "", &partDone{fmt.Sprintf("the router removed %s on %s, but whitehat could not write down what it removed (%v), so it stopped there and Undo may not be able to put it back. What was removed: %s",
			forwardCount(len(closed)), forwardWords(target), noteErr, was)}
	}
	switch {
	case len(open) == 0:
		return was, "the router no longer forwards it", nil
	case len(closed) == 0 && len(found) == 1 && strings.HasSuffix(open[0], "still lists it"):
		return "", "", fmt.Errorf("the router said yes but still lists it; some routers take forwards back only from their own settings page")
	case len(closed) == 0 && len(found) == 1:
		_, why, _ := strings.Cut(open[0], ": ")
		return "", "", fmt.Errorf("the router did not remove it: %s", why)
	case len(closed) == 0:
		return "", "", fmt.Errorf("the router removed none of the %d forwards on %s, so nothing has changed (%s). Some routers take forwards back only from their own settings page",
			len(found), forwardWords(target), strings.Join(open, "; "))
	}
	return was, "", &partDone{fmt.Sprintf("the router removed %d of the %d forwards on %s, and %s still open (%s). Undo puts back only the %s it removed. Press Fix this again to try the rest, or remove them on the router's own settings page",
		len(closed), len(found), forwardWords(target), isAre(len(open)), strings.Join(open, "; "), forwardCount(len(closed)))}
}

// routerReopen asks the router to put back the forwards in was: whitehat's
// note of what is still to put back, or, for a fix made before there was a
// note, what the log kept. Each one the router takes back leaves the note at
// once and the others stay in it, so running Undo again tries only those.
func routerReopen(ctx context.Context, env, target, was string, now time.Time) error {
	var list []upnp.Forward
	if err := json.Unmarshal([]byte(was), &list); err != nil || len(list) == 0 {
		return fmt.Errorf("the log does not say what the forward was, so it cannot be put back")
	}
	// Checked for all of them before the router is asked for any.
	for _, f := range list {
		if fmt.Sprintf("%s/%d", strings.ToLower(f.Protocol), f.ExternalPort) != target {
			return fmt.Errorf("the log's record of the forward does not match %s", target)
		}
	}
	// What is to put back is in the note from here on, whatever happens next.
	noteErr := router.KeepClosed(env, target, list)
	rt, err := routerDiscover(ctx)
	if err != nil {
		return err
	}
	// A forward the router lists again already (the program that wanted it
	// may have asked for it again) is back: asking would write over it.
	listed, _, _ := rt.Forwards(ctx)
	left := append([]upnp.Forward(nil), list...)
	var failed []string
	back := 0
	for _, f := range list {
		if !hasForward(listed, f) {
			if ctx.Err() != nil {
				failed = append(failed, forwardFrom(f)+": the router was not asked")
				continue
			}
			if err := rt.Reopen(ctx, f); err != nil {
				failed = append(failed, forwardFrom(f)+": "+err.Error())
				continue
			}
		}
		back++
		left = withoutForward(left, f)
		if err := router.KeepClosed(env, target, left); err != nil {
			noteErr = err
		}
	}
	keepRouter(ctx, env, now)
	if back > 0 {
		writeEvidence(env, "router", map[string]string{"action": "reopen", "forward": target, "by": "Fix this, undo",
			"back": strconv.Itoa(back), "of": strconv.Itoa(len(list))}, now)
	}
	if len(failed) == 0 {
		// All are back. If the note could not be written it still names them:
		// the next Undo then finds them on the router and asks for nothing.
		return nil
	}
	// Whether a later Undo can try again depends on the note: the log will
	// say that this undo failed, and no longer offers what the forward was.
	again := "whitehat still knows what " + itThey(len(failed), "it was", "they were") + ": run Undo again and it tries only " + itThey(len(failed), "that one", "those")
	if noteErr != nil {
		b, _ := json.Marshal(left)
		again = fmt.Sprintf("whitehat could not write down what is still to put back (%v), so Undo cannot try again by itself; add %s on the router's own settings page: %s", noteErr, itThey(len(failed), "it", "them"), b)
	}
	switch {
	case len(list) == 1:
		_, why, _ := strings.Cut(failed[0], ": ")
		return fmt.Errorf("the router did not put it back: %s. %s", why, again)
	case back == 0:
		return fmt.Errorf("the router put back none of the %d forwards on %s (%s). %s",
			len(list), forwardWords(target), strings.Join(failed, "; "), again)
	}
	return &partDone{fmt.Sprintf("the router put back %d of the %d forwards on %s; %s not back (%s). %s",
		back, len(list), forwardWords(target), isAre(len(failed)), strings.Join(failed, "; "), again)}
}

// forwardFrom names one of several forwards of the same port by what tells
// them apart on the router: who on the internet it lets in.
func forwardFrom(f upnp.Forward) string {
	if f.RemoteHost == "" {
		return "the one open to every internet address"
	}
	return "the one open to " + f.RemoteHost + " only"
}

func forwardCount(n int) string {
	if n == 1 {
		return "1 forward"
	}
	return strconv.Itoa(n) + " forwards"
}

func isAre(n int) string { return itThey(n, "1 is", strconv.Itoa(n)+" are") }

func itThey(n int, one, more string) string {
	if n == 1 {
		return one
	}
	return more
}

func hasForward(list []upnp.Forward, f upnp.Forward) bool {
	for _, g := range list {
		if g.Same(f) {
			return true
		}
	}
	return false
}

// withoutForward is list without the forward the router knows as f.
func withoutForward(list []upnp.Forward, f upnp.Forward) []upnp.Forward {
	var out []upnp.Forward
	for _, g := range list {
		if !g.Same(f) {
			out = append(out, g)
		}
	}
	return out
}

// withForward is list with f, in place of an older note of the same forward.
func withForward(list []upnp.Forward, f upnp.Forward) []upnp.Forward {
	return append(withoutForward(list, f), f)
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
	var part *partDone
	if errors.As(err, &part) {
		// Not "fixed": part is left. What was done is in was, for Undo.
		r.State, r.Detail = "failed", detail+"; only part of it was done: "+err.Error()
	} else if err != nil {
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
	if n.Left != nil {
		// The fix's own note says exactly what is still changed, also after a
		// fix or an undo that stopped part-way.
		if left, more := n.Left(opt.LogDir, s.Target); more {
			was, ok = left, true
		}
	}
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
