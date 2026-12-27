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
//   - each is logged as a targeted fix is, and Undo reverses it (undo.go);
//     each is also written to the evidence record.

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
	// Proven narrows what Left gave to what the log says whitehat changed. The
	// note lies in the environment folder, where others may write; an undo
	// with administrator rights goes only by what such a run logged.
	Proven func(left string, logged []string) (was string, ok bool)
	// Undid says, for the line that calls the fix undone, what is back.
	Undid func(was string) string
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
		Does:    "It adds two firewall rules of whitehat's own that stop this computer from talking to that one address, until you take them off (whitehat contain -undo <address>). Nothing else is blocked.",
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
				if e.Address != a.String() || !e.Confirmed {
					continue
				}
				if e.Until != nil {
					// The live watch blocks for a week; a press blocks for good.
					return "bad", target + " is blocked only until " + e.Until.UTC().Format("2006-01-02 15:04 UTC")
				}
				return "ok", target + " is blocked already"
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
			if _, err := containUndo(ctx, env, &a, nil, now); err != nil && !errors.Is(err, contain.ErrNotBlocked) {
				return err // one somebody took off already is off, as was asked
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
		Proven: provenForwards,
		Undid:  forwardsGoTo,
	},
}

// partDone is the error of a fix or an undo that did part of what it was
// asked and could not do the rest. What it did stays done, and is kept so
// that it can still be reversed, or finished, later.
type partDone struct{ words string }

func (e *partDone) Error() string { return e.words }

// routerClose asks the router to remove every forward target names. The
// router takes them one at a time, so some may go and others stay. Each is
// written into whitehat's note (router.Closed) before the router is asked, and
// taken out again when it turns out to have stayed: so the note names every
// forward that went, also when whitehat is stopped in between or the router's
// answer is lost. What went is decided by reading the router's list again. The
// "was" given back for the log says the same, and Undo puts back that and
// nothing else.
func routerClose(ctx context.Context, env, target string, now time.Time) (string, string, error) {
	rt, found, err := routerForwards(ctx, target)
	if err != nil {
		return "", "", err
	}
	// What the router lists now is not removed, whatever an older note says.
	note := router.Closed(env, target)
	var older []upnp.Forward // noted, and the port goes to another computer now
	for _, f := range found {
		if o, ok := findForward(note, f); ok && (o.InternalClient != f.InternalClient || o.InternalPort != f.InternalPort) {
			older = append(older, o)
		}
		note = withoutForward(note, f)
	}
	type refusal struct {
		f   upnp.Forward
		err error
	}
	var said []upnp.Forward // the router said it removed these
	var refused []refusal   // the router said no, or its answer was lost
	var open []string       // each forward that stays, and why
	var noteErr error
	for _, f := range found {
		if noteErr == nil && ctx.Err() == nil {
			if noteErr = router.KeepClosed(env, target, withForward(note, f)); noteErr == nil {
				note = withForward(note, f)
				if err := rt.Close(ctx, f); err != nil {
					refused = append(refused, refusal{f, err})
				} else {
					said = append(said, f)
				}
				continue
			}
		}
		why := ": the router was not asked"
		if noteErr != nil {
			why += fmt.Sprintf(", because whitehat could not write down what it would remove (%v)", noteErr)
		}
		open = append(open, forwardFrom(f)+why)
	}
	keepRouter(ctx, env, now)

	// A router may say yes and keep the forward, and it may remove one and
	// its answer not arrive. Its list, read again, says which.
	listed, _, readErr := rt.Forwards(ctx)
	var closed []upnp.Forward
	var unsure []upnp.Forward // neither the answer nor the list says
	var lost error
	for _, f := range said {
		if hasForward(listed, f) {
			open = append(open, forwardFrom(f)+": the router said yes but still lists it")
			note = withoutForward(note, f)
			continue
		}
		closed = append(closed, f)
	}
	for _, r := range refused {
		var no *upnp.Fault
		clear := errors.As(r.err, &no)
		switch {
		case hasForward(listed, r.f):
			open = append(open, forwardFrom(r.f)+": "+r.err.Error())
			note = withoutForward(note, r.f)
		case clear && no.Code == 714:
			// Gone before whitehat asked: not open, and not Undo's to put back.
			note = withoutForward(note, r.f)
		case readErr == nil:
			closed = append(closed, r.f)
		case clear:
			open = append(open, forwardFrom(r.f)+": "+r.err.Error())
			note = withoutForward(note, r.f)
		default:
			unsure, lost = append(unsure, r.f), r.err
		}
	}
	// Where the port was not freed, the older note of it still holds.
	for _, o := range older {
		if !hasForward(note, o) {
			note = append(note, o)
		}
	}
	// Should this write fail, the note names forwards that stayed as well.
	// Undo asks for none that the router lists, so that does no harm.
	_ = router.KeepClosed(env, target, note)

	was := ""
	if went := append(append([]upnp.Forward(nil), closed...), unsure...); len(went) > 0 {
		b, err := json.Marshal(went)
		if err != nil {
			return "", "", err
		}
		was = string(b)
	}
	if len(closed) > 0 {
		writeEvidence(env, "router", map[string]string{"action": "close", "forward": target, "by": "Fix this",
			"removed": strconv.Itoa(len(closed)), "of": strconv.Itoa(len(found))}, now)
	}
	notKnown := ""
	if len(unsure) > 0 {
		notKnown = fmt.Sprintf("it is not known whether the router removed %s: its answer was lost (%v) and its list could not be read again. Press Fix this again to look once more; if it is gone, Undo can still put it back",
			forwardCount(len(unsure)), lost)
	}
	switch {
	case len(open) == 0 && notKnown == "":
		return was, "the router no longer forwards it", nil
	case len(closed) == 0 && len(open) == 0:
		return was, "", errors.New(notKnown)
	case len(closed) == 0 && len(found) == 1 && strings.HasSuffix(open[0], "still lists it"):
		return "", "", fmt.Errorf("the router said yes but still lists it; some routers take forwards back only from their own settings page")
	case len(closed) == 0 && len(found) == 1:
		_, why, _ := strings.Cut(open[0], ": ")
		return "", "", fmt.Errorf("the router did not remove it: %s", why)
	case len(closed) == 0 && notKnown != "":
		return was, "", fmt.Errorf("of the %d forwards on %s %s still open (%s); %s", len(found), forwardWords(target), isAre(len(open)), strings.Join(open, "; "), notKnown)
	case len(closed) == 0:
		return "", "", fmt.Errorf("the router removed none of the %d forwards on %s, so nothing has changed (%s). Some routers take forwards back only from their own settings page",
			len(found), forwardWords(target), strings.Join(open, "; "))
	}
	rest := ""
	if len(open) > 0 {
		rest = fmt.Sprintf(", and %s still open (%s)", isAre(len(open)), strings.Join(open, "; "))
	}
	if notKnown != "" {
		return was, "", &partDone{fmt.Sprintf("the router removed %d of the %d forwards on %s%s; %s", len(closed), len(found), forwardWords(target), rest, notKnown)}
	}
	return was, "", &partDone{fmt.Sprintf("the router removed %d of the %d forwards on %s%s. Undo puts back only the %s it removed. Press Fix this again to try the rest, or remove them on the router's own settings page",
		len(closed), len(found), forwardWords(target), rest, forwardCount(len(closed)))}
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
	// What the note has besides (see provenForwards) stays in it.
	others := router.Closed(env, target)
	for _, f := range list {
		others = withoutForward(others, f)
	}
	keep := func(left []upnp.Forward) error {
		return router.KeepClosed(env, target, append(append([]upnp.Forward(nil), others...), left...))
	}
	noteErr := keep(list)
	rt, err := routerDiscover(ctx)
	if err != nil {
		return err
	}
	// A forward the router lists again already (the program that wanted it
	// may have asked for it again) is back. One that now goes to another
	// computer is not: asking would write over it on some routers, so it is
	// said and stays in the note.
	listed, _, _ := rt.Forwards(ctx)
	left := append([]upnp.Forward(nil), list...)
	var failed []string
	back := 0
	for _, f := range list {
		g, there := findForward(listed, f)
		if there && (g.InternalClient != f.InternalClient || g.InternalPort != f.InternalPort) {
			failed = append(failed, fmt.Sprintf("%s: the router now forwards that port to %s port %d", forwardFrom(f), g.InternalClient, g.InternalPort))
			continue
		}
		if !there || f.Enabled && !g.Enabled {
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
		if err := keep(left); err != nil {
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
	_, ok := findForward(list, f)
	return ok
}

// findForward gives the forward of list that the router knows as f. It may go
// to another computer than f did.
func findForward(list []upnp.Forward, f upnp.Forward) (upnp.Forward, bool) {
	for _, g := range list {
		if g.Same(f) {
			return g, true
		}
	}
	return upnp.Forward{}, false
}

// provenForwards is what of left, whitehat's note, the log's records of its
// own fixes name as well: the same forward to the same computer and port.
func provenForwards(left string, logged []string) (string, bool) {
	var note, out []upnp.Forward
	if json.Unmarshal([]byte(left), &note) != nil {
		return "", false
	}
	for _, f := range note {
		for _, was := range logged {
			var list []upnp.Forward
			if json.Unmarshal([]byte(was), &list) != nil {
				continue
			}
			if g, ok := findForward(list, f); ok && g.InternalClient == f.InternalClient && g.InternalPort == f.InternalPort {
				out = append(out, f)
				break
			}
		}
	}
	b, err := json.Marshal(out)
	return string(b), err == nil && len(out) > 0
}

// forwardsGoTo says where the forwards in was go, for the line that says they
// are back.
func forwardsGoTo(was string) string {
	var list []upnp.Forward
	if json.Unmarshal([]byte(was), &list) != nil || len(list) == 0 {
		return ""
	}
	var to []string
	for _, f := range list {
		to = append(to, f.InternalClient+" port "+strconv.Itoa(f.InternalPort))
	}
	return "it forwards to " + strings.Join(to, " and ") + " again"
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

// nativeAsYou says whether a native fix runs as the person.
func nativeAsYou(kind string) bool {
	n, ok := NativeByID(kind)
	return ok && n.AsYou
}

func init() { remediate.NativeTitle, remediate.NativeAsYou = nativeTitle, nativeAsYou }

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
	defer remediate.Hold(ctx)()
	if opt.Mode == remediate.ModeAlone {
		if at, ok := remediate.LoadUndone(opt.LogDir).Leaves(p.here(), p.Host.Name, s.Kind, s.Target); ok {
			r.State, r.Detail = "left", remediate.TookBack(at)
			return r
		}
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
		r.Part = true
		r.State, r.Detail = "failed", detail+"; only part of it was done: "+err.Error()
	} else if err != nil {
		r.State, r.Detail = "failed", detail+"; it did not work: "+err.Error()
	} else {
		r.State, r.Detail = "fixed", "was: "+detail+"; now: "+done
	}
	remediate.LogFix(opt.LogDir, opt.Now, s.Kind, s.Target, p.Host.Name, was, r.State, r.Detail, opt.mode(), p.Finding.Key)
	return r
}

// undoNative reverses one native step that the log shows whitehat made, and
// says what is back.
func (p *Plan) undoNative(ctx context.Context, n Native, s Step, opt Options) (string, error) {
	defer remediate.Hold(ctx)()
	was, ok := remediate.LastFix(opt.LogDir, s.Kind, s.Target, p.madeOn())
	if n.Left != nil {
		// The fix's own note says exactly what is still changed, also after a
		// fix or an undo that stopped part-way.
		left, more := n.Left(opt.LogDir, s.Target)
		if more && remediate.Elevated != nil && remediate.Elevated() {
			left, more = n.Proven(left, remediate.LoggedWas(opt.LogDir, s.Kind, s.Target, p.madeOn()))
		}
		if more {
			was, ok = left, true
		}
	}
	if !ok && n.AsYou && remediate.Elevated != nil && remediate.Elevated() {
		// Such a fix is mostly made without those rights, and then its record
		// is where others may write too.
		return "", fmt.Errorf("this window has administrator rights, and with those whitehat undoes only what it logged with them; nothing is logged so for this on %s. If the fix was made in the ordinary way, undo it from whitehat's page or from an ordinary window", p.Host.Name)
	}
	if !ok {
		return "", fmt.Errorf("%s does not show that whitehat made that change on %s, so there is nothing of its own to undo", remediate.LogWords, p.Host.Name)
	}
	err := n.Undo(ctx, opt.LogDir, s.Target, was, opt.Now)
	outcome, back := "undone", ""
	if err != nil {
		outcome = "undo failed"
	} else if n.Undid != nil {
		back = n.Undid(was)
	}
	if s.Kind == remediate.BlockKind && err == nil {
		remediate.LogUnblocked(opt.LogDir, opt.Now, s.Target, p.madeOn())
	} else {
		remediate.LogUndo(opt.LogDir, opt.Now, s.Kind, s.Target, p.madeOn(), outcome)
	}
	return back, err
}
