package fix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/contain"
	"whitehat/internal/remediate"
	"whitehat/internal/router"
	"whitehat/internal/upnp"
)

// fakeFirewall stands in for internal/contain.
type fakeFirewall struct {
	blocked map[string]bool
	until   map[string]time.Time // those that end by themselves
	calls   []string
}

func (f *fakeFirewall) install(t *testing.T) {
	t.Helper()
	f.blocked = map[string]bool{}
	oldB, oldU, oldS, oldSeal, oldEv := containBlock, containUndo, containStatus, sealProblem, writeEvidence
	t.Cleanup(func() {
		containBlock, containUndo, containStatus, sealProblem, writeEvidence = oldB, oldU, oldS, oldSeal, oldEv
	})
	containBlock = func(_ context.Context, _ string, a netip.Addr, opt contain.Options, _ time.Time) (contain.State, error) {
		f.calls = append(f.calls, "block "+a.String())
		f.blocked[a.String()] = true
		delete(f.until, a.String())
		return contain.State{}, nil
	}
	containUndo = func(_ context.Context, _ string, a *netip.Addr, _ contain.System, _ time.Time) (contain.State, error) {
		f.calls = append(f.calls, "undo "+a.String())
		delete(f.blocked, a.String())
		return contain.State{}, nil
	}
	containStatus = func(context.Context, string) (contain.State, error) {
		var st contain.State
		for a := range f.blocked {
			e := contain.Entry{Address: a, Confirmed: true}
			if u, ok := f.until[a]; ok {
				e.Until = &u
			}
			st.Blocks = append(st.Blocks, e)
		}
		return st, nil
	}
	sealProblem = func(string) string { return "" }
	writeEvidence = func(string, string, map[string]string, time.Time) {}
}

func bad(host, addr string) assess.Finding {
	return assess.Finding{Key: "badaddr/" + host + "/" + addr, Host: host, Severity: "critical", Title: host + " talked to " + addr,
		Fixes: []assess.Fix{{Kind: "block-address", Target: addr}}, FixesPartial: true}
}

func TestBlockAddressFix(t *testing.T) {
	fw := &fakeFirewall{}
	fw.install(t)
	all := []assess.Finding{bad("here", "11.2.3.4"), bad("there", "11.2.3.4"), bad("here", "11.2.3.4; calc")}
	all[2].Key = "badaddr/here/odd"

	// Without containment in the charter: not allowed, and it says how.
	env := environment(t, "| auto_actions | approve |\n", all...)
	if p, _ := For(env, "badaddr/here/11.2.3.4", "here"); !strings.Contains(p.Blocked, "whitehat alone -rules containment=allowed") {
		t.Errorf("no containment: %q", p.Blocked)
	}

	env = environment(t, "| auto_actions | approve |\n| containment | allowed |\n| remote_fixes | ssh |\n", all...)
	p, err := For(env, "badaddr/here/11.2.3.4", "here")
	if err != nil || p.Blocked != "" || len(p.Steps) != 1 || !p.AsksFirst() || !strings.Contains(p.Describe(), "can be undone") {
		t.Fatalf("plan: %v %+v\n%s", err, p, p.Describe())
	}
	// Only on the computer itself, never over SSH.
	if p, _ := For(env, "badaddr/there/11.2.3.4", "here"); !strings.Contains(p.Blocked, "on there itself") {
		t.Errorf("another host: %q", p.Blocked)
	}
	// A target that is not a plain IPv4 address is no step at all.
	if p, _ := For(env, "badaddr/here/odd", "here"); !p.NoFix {
		t.Errorf("odd target: %+v", p)
	}
	// Never in a batch, so never alone either.
	b, err := All(env, "here", nil)
	if err != nil || len(b.Do) != 0 {
		t.Fatalf("batch: %v %+v", err, b)
	}

	res, err := p.Apply(context.Background(), Options{LogDir: env, Now: now})
	if err != nil || len(res) != 1 || res[0].State != "fixed" || strings.Join(fw.calls, ",") != "block 11.2.3.4" {
		t.Fatalf("apply: %v %+v %v", err, res, fw.calls)
	}
	if log, _ := os.ReadFile(filepath.Join(env, "remediation-log.jsonl")); !strings.Contains(string(log), `"control":"block-address","target":"11.2.3.4"`) {
		t.Errorf("log: %s", log)
	}
	// Pressed again: blocked already, nothing more is done.
	if res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)}); res[0].State != "ok" || len(fw.calls) != 1 {
		t.Errorf("again: %+v %v", res, fw.calls)
	}
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(2 * time.Minute)}); len(lines) != 1 || !strings.HasPrefix(lines[0], "[undone]") || fw.blocked["11.2.3.4"] {
		t.Errorf("undo: %v %v", lines, fw.calls)
	}
}

// The live watch blocks for a week. Fix this on the finding then is no "blocked
// already": it makes the block last.
func TestBlockAddressForGood(t *testing.T) {
	fw := &fakeFirewall{}
	fw.install(t)
	fw.blocked["11.2.3.4"], fw.until = true, map[string]time.Time{"11.2.3.4": now.Add(48 * time.Hour)}
	env := environment(t, "| auto_actions | approve |\n| containment | auto |\n", bad("here", "11.2.3.4"))
	p, err := For(env, "badaddr/here/11.2.3.4", "here")
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Apply(context.Background(), Options{LogDir: env, Now: now})
	if err != nil || len(res) != 1 || res[0].State != "fixed" || !strings.Contains(res[0].Detail, "blocked only until ") || len(fw.until) != 0 {
		t.Errorf("%v %+v, still ends: %v", err, res, fw.until)
	}
}

// Taken off by hand, or logged by a run that could not tell which host of the
// charter this is: Undo is done all the same, and the block is off the list.
func TestBlockAddressUndoneElsewhere(t *testing.T) {
	ownLog(t, true)
	fw := &fakeFirewall{}
	fw.install(t)
	containUndo = func(_ context.Context, _ string, a *netip.Addr, _ contain.System, _ time.Time) (contain.State, error) {
		return contain.State{}, fmt.Errorf("no block of %s: %w", a, contain.ErrNotBlocked)
	}
	env := environment(t, "| auto_actions | approve |\n| containment | auto |\n", bad("here", "11.2.3.4"))
	remediate.LogBlock(env, now, "11.2.3.4", "", "", remediate.ModeAlone, now.Add(48*time.Hour))
	list := ToTakeBack(env, "here")
	if len(list) != 1 || list[0].Plan == nil {
		t.Fatalf("to take back: %+v", list)
	}
	lines := list[0].Plan.Undo(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)})
	if done, why := UndoLines(lines); done != 1 || len(why) != 0 {
		t.Errorf("undo: %v", lines)
	}
	if list := ToTakeBack(env, "here"); len(list) != 0 {
		t.Errorf("still offered: %+v", list)
	}
	if _, ok := remediate.LoadUndone(env).Leaves(true, "here", remediate.BlockKind, "11.2.3.4"); !ok {
		t.Error("the watch may block it again")
	}
	// Whitehat by itself leaves it; Fix this blocks it again.
	p, err := For(env, "badaddr/here/11.2.3.4", "here")
	if err != nil {
		t.Fatal(err)
	}
	if res, err := p.Apply(context.Background(), Options{LogDir: env, Now: now.Add(2 * time.Minute), Mode: remediate.ModeAlone}); err != nil || res[0].State != "left" || len(fw.calls) != 0 {
		t.Errorf("by itself: %v %+v %v", err, res, fw.calls)
	}
	if res, err := p.Apply(context.Background(), Options{LogDir: env, Now: now.Add(3 * time.Minute)}); err != nil || res[0].State != "fixed" || len(fw.calls) != 1 {
		t.Errorf("Fix this: %v %+v %v", err, res, fw.calls)
	}
}

// fakeRouter stands in for the home router.
type fakeRouter struct {
	list  []upnp.Forward
	calls []string
	// refuse: what the router says no to, as "close <remote host>" or
	// "reopen <remote host>".
	refuse map[string]bool
	// lost: the router removes the forward open to that remote host, and its
	// answer does not arrive.
	lost map[string]bool
	// deaf: after a lost answer the router's list cannot be read either.
	deaf, silent bool
}

func (r *fakeRouter) Forwards(context.Context) ([]upnp.Forward, int, error) {
	if r.silent {
		return nil, 0, errors.New("no answer")
	}
	return append([]upnp.Forward(nil), r.list...), 0, nil
}

func (r *fakeRouter) Close(_ context.Context, f upnp.Forward) error {
	r.calls = append(r.calls, "close "+f.Protocol)
	if r.refuse["close "+f.RemoteHost] {
		return errors.New("the router answered 714")
	}
	var kept []upnp.Forward
	for _, g := range r.list {
		if !g.Same(f) {
			kept = append(kept, g)
		}
	}
	r.list = kept
	if r.lost[f.RemoteHost] {
		r.silent = r.deaf
		return errors.New("timed out")
	}
	return nil
}

func (r *fakeRouter) Reopen(_ context.Context, f upnp.Forward) error {
	r.calls = append(r.calls, "reopen "+f.InternalClient)
	if r.refuse["reopen "+f.RemoteHost] {
		return errors.New("the router answered 718")
	}
	r.list = append(r.list, f)
	return nil
}

func (r *fakeRouter) Label() (string, string) {
	return "Test Router", "http://192.168.1.1:5000/desc.xml"
}

func forward(host string) assess.Finding {
	return assess.Finding{Key: "router/" + host + "/forward-tcp-3389", Host: host, Severity: "high", Title: "the router forwards 3389",
		Fixes: []assess.Fix{{Kind: "router-close", Target: "tcp/3389"}}}
}

func TestRouterCloseFix(t *testing.T) {
	rt := &fakeRouter{list: []upnp.Forward{
		{ExternalPort: 3389, Protocol: "TCP", InternalClient: "192.168.1.20", InternalPort: 3389, Description: "RDP", Enabled: true},
		{ExternalPort: 51413, Protocol: "UDP", InternalClient: "192.168.1.30", InternalPort: 51413, Enabled: true},
	}}
	old, oldEv := routerDiscover, writeEvidence
	t.Cleanup(func() { routerDiscover, writeEvidence, router.Discover = old, oldEv, old })
	routerDiscover = func(context.Context) (router.Router, error) { return rt, nil }
	router.Discover = routerDiscover // keepRouter reads the router again
	writeEvidence = func(string, string, map[string]string, time.Time) {}

	all := []assess.Finding{forward("here"), forward("tux"), forward("there")}
	env := environment(t, "| auto_actions | approve |\n| remote_fixes | ssh |\n", all...)
	// No charter rule is needed, no administrator rights, and any system will
	// do; but only on the computer that asked the router.
	p, err := For(env, "router/here/forward-tcp-3389", "here")
	if err != nil || p.Blocked != "" || !p.AsYou || !p.RunsAnywhere() || !p.AsksFirst() {
		t.Fatalf("plan: %v %+v", err, p)
	}
	if p, _ := For(env, "router/tux/forward-tcp-3389", "tux"); p.Blocked != "" {
		t.Errorf("on Linux: %q", p.Blocked)
	}
	if p, _ := For(env, "router/there/forward-tcp-3389", "here"); !strings.Contains(p.Blocked, "on there itself") {
		t.Errorf("another host: %q", p.Blocked)
	}
	if b, _ := All(env, "here", nil); len(b.Do) != 0 || len(b.Left) == 0 || !strings.Contains(b.Left[0].Why, "changes the home router") {
		t.Errorf("batch: %+v", b)
	}

	res, err := p.Apply(context.Background(), Options{LogDir: env, Now: now})
	if err != nil || len(res) != 1 || res[0].State != "fixed" || len(rt.list) != 1 || rt.list[0].ExternalPort != 51413 {
		t.Fatalf("apply: %v %+v %+v", err, res, rt.list)
	}
	// What the router says now is kept, for the overview.
	if kept, ok := router.Load(env); !ok || len(kept.Forwards) != 1 {
		t.Errorf("kept: %+v", kept)
	}
	if res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)}); res[0].State != "ok" {
		t.Errorf("again: %+v", res)
	}
	// Undo puts back exactly what was there.
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(2 * time.Minute)}); len(lines) != 1 || !strings.HasPrefix(lines[0], "[undone]") {
		t.Fatalf("undo: %v", lines)
	}
	if len(rt.list) != 2 || rt.list[1].InternalClient != "192.168.1.20" || rt.list[1].Description != "RDP" || !rt.list[1].Enabled {
		t.Errorf("after undo: %+v", rt.list)
	}
	// A target that is not protocol/port is no step at all.
	for _, bad := range []string{"tcp/0", "tcp/65536", "icmp/1", "tcp/22;x", "TCP/22"} {
		if forwardRe.MatchString(bad) {
			t.Errorf("%q passes", bad)
		}
	}
}

// threeForwards is a router with three forwards of TCP port 3389, told apart
// by who on the internet each lets in, and one of another port.
func threeForwards(t *testing.T) (*fakeRouter, *Plan, string) {
	t.Helper()
	rt := &fakeRouter{refuse: map[string]bool{}, list: []upnp.Forward{
		{ExternalPort: 3389, Protocol: "TCP", InternalClient: "192.168.1.20", InternalPort: 3389, Description: "RDP", Enabled: true},
		{RemoteHost: "198.51.100.7", ExternalPort: 3389, Protocol: "TCP", InternalClient: "192.168.1.21", InternalPort: 3389, Enabled: true},
		{RemoteHost: "203.0.113.9", ExternalPort: 3389, Protocol: "TCP", InternalClient: "192.168.1.22", InternalPort: 3390, Enabled: true},
		{ExternalPort: 51413, Protocol: "UDP", InternalClient: "192.168.1.30", InternalPort: 51413, Enabled: true},
	}}
	old, oldEv := routerDiscover, writeEvidence
	t.Cleanup(func() { routerDiscover, writeEvidence, router.Discover = old, oldEv, old })
	routerDiscover = func(context.Context) (router.Router, error) { return rt, nil }
	router.Discover = routerDiscover
	writeEvidence = func(string, string, map[string]string, time.Time) {}
	env := environment(t, "| auto_actions | approve |\n", forward("here"))
	p, err := For(env, "router/here/forward-tcp-3389", "here")
	if err != nil || p.Blocked != "" {
		t.Fatalf("plan: %v %+v", err, p)
	}
	return rt, p, env
}

// remoteHosts says which forwards of TCP port 3389 a list holds.
func remoteHosts(list []upnp.Forward) string {
	var out []string
	for _, f := range router.Find(list, "tcp", 3389) {
		out = append(out, "["+f.RemoteHost+"]")
	}
	return strings.Join(out, "")
}

// The router removes the first and the third forward and refuses the second:
// the result is not "fixed", whitehat's note and the log hold exactly the two
// that went, and Undo puts back those two and nothing else.
func TestRouterClosePartWay(t *testing.T) {
	rt, p, env := threeForwards(t)
	rt.refuse["close 198.51.100.7"] = true

	res, err := p.Apply(context.Background(), Options{LogDir: env, Now: now})
	if err != nil || len(res) != 1 || res[0].State != "failed" {
		t.Fatalf("apply: %v %+v", err, res)
	}
	for _, want := range []string{"only part of it was done", "removed 2 of the 3 forwards on TCP port 3389", "1 is still open", "the one open to 198.51.100.7 only: the router answered 714", "Undo puts back only the 2 forwards it removed"} {
		if !strings.Contains(res[0].Detail, want) {
			t.Errorf("detail lacks %q: %s", want, res[0].Detail)
		}
	}
	if got := remoteHosts(rt.list); got != "[198.51.100.7]" || len(rt.list) != 2 {
		t.Errorf("on the router: %s %+v", got, rt.list)
	}
	if got := remoteHosts(router.Closed(env, "tcp/3389")); got != "[][203.0.113.9]" {
		t.Errorf("note: %s", got)
	}
	// The log's "was" names the two that went, not the one that stayed.
	log, _ := os.ReadFile(filepath.Join(env, "remediation-log.jsonl"))
	if s := string(log); !strings.Contains(s, `"outcome":"failed"`) || strings.Contains(s, `"outcome":"fixed"`) ||
		!res[0].Part || !strings.Contains(s, `192.168.1.22`) || strings.Contains(s, `192.168.1.21`) {
		t.Errorf("log: %s", s)
	}

	rt.calls = nil
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)}); len(lines) != 1 || !strings.HasPrefix(lines[0], "[undone]") {
		t.Fatalf("undo: %v", lines)
	}
	if strings.Join(rt.calls, ",") != "reopen 192.168.1.20,reopen 192.168.1.22" {
		t.Errorf("undo asked: %v", rt.calls)
	}
	if got := remoteHosts(rt.list); got != "[198.51.100.7][][203.0.113.9]" || len(rt.list) != 4 {
		t.Errorf("after undo: %s", got)
	}
	if left := router.Closed(env, "tcp/3389"); len(left) != 0 {
		t.Errorf("note after undo: %+v", left)
	}
	// Nothing is left to undo, and nothing is asked of the router.
	rt.calls = nil
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(2 * time.Minute)}); !strings.HasPrefix(lines[0], "[not undone]") || len(rt.calls) != 0 {
		t.Errorf("undo twice: %v %v", lines, rt.calls)
	}
}

// A second press after a close that went part-way removes the rest, and Undo
// then puts all of them back.
func TestRouterCloseRestThenUndo(t *testing.T) {
	rt, p, env := threeForwards(t)
	rt.refuse["close 198.51.100.7"] = true
	if res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now}); res[0].State != "failed" {
		t.Fatalf("first: %+v", res)
	}
	delete(rt.refuse, "close 198.51.100.7")
	if res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)}); res[0].State != "fixed" || remoteHosts(rt.list) != "" {
		t.Fatalf("second: %+v %+v", res, rt.list)
	}
	if got := remoteHosts(router.Closed(env, "tcp/3389")); got != "[][203.0.113.9][198.51.100.7]" {
		t.Errorf("note: %s", got)
	}
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(2 * time.Minute)}); !strings.HasPrefix(lines[0], "[undone]") || len(router.Find(rt.list, "tcp", 3389)) != 3 {
		t.Errorf("undo: %v %+v", lines, rt.list)
	}
}

// The router refuses every forward: nothing changed, nothing is noted, and
// there is nothing to undo.
func TestRouterCloseNone(t *testing.T) {
	rt, p, env := threeForwards(t)
	rt.refuse["close "], rt.refuse["close 198.51.100.7"], rt.refuse["close 203.0.113.9"] = true, true, true
	res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now})
	if res[0].State != "failed" || !strings.Contains(res[0].Detail, "removed none of the 3 forwards") || strings.Contains(res[0].Detail, "only part") {
		t.Errorf("apply: %+v", res)
	}
	if left := router.Closed(env, "tcp/3389"); len(left) != 0 || len(rt.list) != 4 {
		t.Errorf("note: %+v", left)
	}
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)}); !strings.HasPrefix(lines[0], "[not undone]") {
		t.Errorf("undo: %v", lines)
	}
}

// Undo puts two of three back and the router refuses the third: it is not
// "undone", the note keeps only the third, and Undo run again asks the router
// for that one alone.
func TestRouterUndoPartWay(t *testing.T) {
	rt, p, env := threeForwards(t)
	if res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now}); res[0].State != "fixed" || remoteHosts(rt.list) != "" {
		t.Fatalf("apply: %+v %+v", res, rt.list)
	}
	if got := remoteHosts(router.Closed(env, "tcp/3389")); got != "[][198.51.100.7][203.0.113.9]" {
		t.Fatalf("note: %s", got)
	}

	rt.refuse["reopen 198.51.100.7"] = true
	rt.calls = nil
	lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)})
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "[not undone]") {
		t.Fatalf("undo: %v", lines)
	}
	for _, want := range []string{"put back 2 of the 3 forwards on TCP port 3389", "1 is not back", "the one open to 198.51.100.7 only: the router answered 718", "run Undo again and it tries only that one"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("line lacks %q: %s", want, lines[0])
		}
	}
	if len(rt.calls) != 3 || remoteHosts(rt.list) != "[][203.0.113.9]" {
		t.Errorf("first undo: %v %+v", rt.calls, rt.list)
	}
	if got := remoteHosts(router.Closed(env, "tcp/3389")); got != "[198.51.100.7]" {
		t.Errorf("note after the first undo: %s", got)
	}
	if log, _ := os.ReadFile(filepath.Join(env, "remediation-log.jsonl")); !strings.Contains(string(log), `"outcome":"undo failed"`) || strings.Contains(string(log), `"outcome":"undone"`) {
		t.Errorf("log: %s", log)
	}

	// Again, with the router willing: only the one that was left is asked for.
	delete(rt.refuse, "reopen 198.51.100.7")
	rt.calls = nil
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(2 * time.Minute)}); len(lines) != 1 || !strings.HasPrefix(lines[0], "[undone]") {
		t.Fatalf("second undo: %v", lines)
	}
	if strings.Join(rt.calls, ",") != "reopen 192.168.1.21" || remoteHosts(rt.list) != "[][203.0.113.9][198.51.100.7]" || len(rt.list) != 4 {
		t.Errorf("second undo: %v %+v", rt.calls, rt.list)
	}
	if left := router.Closed(env, "tcp/3389"); len(left) != 0 {
		t.Errorf("note after the second undo: %+v", left)
	}
	rt.calls = nil
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(3 * time.Minute)}); !strings.HasPrefix(lines[0], "[not undone]") || len(rt.calls) != 0 {
		t.Errorf("third undo: %v %v", lines, rt.calls)
	}
}

// A fix made before whitehat kept its note has only the log to go by: an undo
// of it that goes part-way moves what is left into the note.
func TestRouterUndoFromTheLogAlone(t *testing.T) {
	rt, p, env := threeForwards(t)
	if res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now}); res[0].State != "fixed" {
		t.Fatalf("apply: %+v", res)
	}
	if err := os.Remove(filepath.Join(env, router.Dir, router.ClosedName)); err != nil {
		t.Fatal(err)
	}
	rt.refuse["reopen 203.0.113.9"] = true
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)}); !strings.HasPrefix(lines[0], "[not undone]") {
		t.Fatalf("undo: %v", lines)
	}
	if got := remoteHosts(router.Closed(env, "tcp/3389")); got != "[203.0.113.9]" || remoteHosts(rt.list) != "[][198.51.100.7]" {
		t.Errorf("after the first undo: note %s, router %+v", got, rt.list)
	}
	delete(rt.refuse, "reopen 203.0.113.9")
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(2 * time.Minute)}); !strings.HasPrefix(lines[0], "[undone]") || len(router.Find(rt.list, "tcp", 3389)) != 3 {
		t.Errorf("second undo: %v %+v", lines, rt.list)
	}
}

// The router removes a forward and its answer is lost. Its list says that the
// forward is gone, so the fix worked and Undo puts it back.
func TestRouterCloseAnswerLost(t *testing.T) {
	rt, p, env := threeForwards(t)
	rt.lost = map[string]bool{"198.51.100.7": true}
	res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now})
	if res[0].State != "fixed" || remoteHosts(rt.list) != "" {
		t.Fatalf("apply: %+v", res)
	}
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)}); !strings.HasPrefix(lines[0], "[undone]") || len(router.Find(rt.list, "tcp", 3389)) != 3 {
		t.Errorf("undo: %v %+v", lines, rt.list)
	}
}

// Neither the answer nor the list arrives: it is not called open, not called
// removed, and Undo still knows what it was.
func TestRouterCloseNotKnown(t *testing.T) {
	rt, p, env := threeForwards(t)
	rt.list = rt.list[:1]
	rt.lost, rt.deaf = map[string]bool{"": true}, true
	res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now})
	if res[0].State != "failed" || res[0].Part || !strings.Contains(res[0].Detail, "it is not known whether the router removed 1 forward") || strings.Contains(res[0].Detail, "still open") {
		t.Fatalf("apply: %+v", res)
	}
	rt.silent = false
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)}); !strings.HasPrefix(lines[0], "[undone]") || !strings.Contains(lines[0], "192.168.1.20 port 3389") || remoteHosts(rt.list) != "[]" {
		t.Errorf("undo: %v %+v", lines, rt.list)
	}
}

// A forward that was gone before the router was asked is not Undo's.
func TestRouterCloseGoneAlready(t *testing.T) {
	rt, p, env := threeForwards(t)
	rt.list = rt.list[:1]
	routerDiscover = func(context.Context) (router.Router, error) { return goneRouter{rt}, nil }
	res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now})
	if res[0].State != "fixed" || len(router.Closed(env, "tcp/3389")) != 0 {
		t.Errorf("apply: %+v, note %+v", res, router.Closed(env, "tcp/3389"))
	}
}

// goneRouter says that the forward to remove is not there any more.
type goneRouter struct{ *fakeRouter }

func (g goneRouter) Close(context.Context, upnp.Forward) error {
	g.list = nil
	return &upnp.Fault{Code: 714}
}

// Another computer has the port by now: Undo does not call the owner's
// forward back, does not write over the other one, and keeps the note.
func TestRouterUndoPortTaken(t *testing.T) {
	rt, p, env := threeForwards(t)
	if res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now}); res[0].State != "fixed" {
		t.Fatalf("apply: %+v", res)
	}
	rt.list = append(rt.list, upnp.Forward{ExternalPort: 3389, Protocol: "TCP", InternalClient: "192.168.1.77", InternalPort: 3389, Enabled: true})
	rt.calls = nil
	lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)})
	if !strings.HasPrefix(lines[0], "[not undone]") || !strings.Contains(lines[0], "the router now forwards that port to 192.168.1.77 port 3389") {
		t.Errorf("undo: %v", lines)
	}
	if strings.Join(rt.calls, ",") != "reopen 192.168.1.21,reopen 192.168.1.22" {
		t.Errorf("asked: %v", rt.calls)
	}
	if note := router.Closed(env, "tcp/3389"); len(note) != 1 || note[0].InternalClient != "192.168.1.20" {
		t.Errorf("note: %+v", note)
	}
	// Fix this is pressed to free the port and the router refuses: the owner's
	// own forward is still known.
	rt.refuse["close "], rt.refuse["close 198.51.100.7"], rt.refuse["close 203.0.113.9"] = true, true, true
	if res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now.Add(2 * time.Minute)}); res[0].State != "failed" {
		t.Errorf("a refused close: %+v", res)
	}
	if note := router.Closed(env, "tcp/3389"); len(note) != 1 || note[0].InternalClient != "192.168.1.20" {
		t.Errorf("note after a refused close: %+v", note)
	}
}

// A fix made in the ordinary way cannot be undone with administrator rights;
// the answer says where it can, and does not deny the fix.
func TestRouterUndoElevatedSaysWhere(t *testing.T) {
	rt, p, env := threeForwards(t)
	if res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now}); res[0].State != "fixed" {
		t.Fatalf("apply: %+v", res)
	}
	was := remediate.Elevated
	t.Cleanup(func() { remediate.Elevated = was })
	remediate.Elevated = func() bool { return true }
	rt.calls = nil
	_, err := p.undoNative(context.Background(), Natives[1], p.Steps[0], Options{LogDir: env, Now: now.Add(time.Minute)})
	if err == nil || len(rt.calls) != 0 || !strings.Contains(err.Error(), "from an ordinary window") {
		t.Errorf("undo: %v %v", err, rt.calls)
	}
}

// With administrator rights Undo goes by whitehat's own log: a forward that
// somebody wrote into the note in the environment folder is not opened.
func TestRouterUndoElevatedNeedsTheLog(t *testing.T) {
	good := upnp.Forward{ExternalPort: 3389, Protocol: "TCP", InternalClient: "192.168.1.20", InternalPort: 3389, Enabled: true}
	other := good
	other.RemoteHost, other.InternalClient = "203.0.113.9", "192.168.1.50"
	moved := good
	moved.InternalPort = 22
	text := func(f ...upnp.Forward) string { b, _ := json.Marshal(f); return string(b) }
	if got, ok := provenForwards(text(good, other), []string{"unblocked", text(good)}); !ok || got != text(good) {
		t.Errorf("proven: %s %v", got, ok)
	}
	for _, note := range []string{text(moved), text(other), "x", "null"} {
		if got, ok := provenForwards(note, []string{text(good)}); ok {
			t.Errorf("%s: %s was believed", note, got)
		}
	}

	rt, p, env := threeForwards(t)
	rt.list = nil
	was := remediate.Elevated
	t.Cleanup(func() { remediate.Elevated = was })
	remediate.Elevated = func() bool { return true }
	if err := router.KeepClosed(env, "tcp/3389", []upnp.Forward{moved}); err != nil {
		t.Fatal(err)
	}
	// Nothing is logged for this folder, so nothing is whitehat's to undo.
	if _, err := p.undoNative(context.Background(), Natives[1], p.Steps[0], Options{LogDir: env, Now: now}); err == nil || len(rt.calls) != 0 {
		t.Errorf("undo of a planted note: %v %v", err, rt.calls)
	}
}
