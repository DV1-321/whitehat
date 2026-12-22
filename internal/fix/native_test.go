package fix

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/contain"
	"whitehat/internal/router"
	"whitehat/internal/upnp"
)

// fakeFirewall stands in for internal/contain.
type fakeFirewall struct {
	blocked map[string]bool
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
			st.Blocks = append(st.Blocks, contain.Entry{Address: a, Confirmed: true})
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

// fakeRouter stands in for the home router.
type fakeRouter struct {
	list  []upnp.Forward
	calls []string
}

func (r *fakeRouter) Forwards(context.Context) ([]upnp.Forward, int, error) {
	return append([]upnp.Forward(nil), r.list...), 0, nil
}

func (r *fakeRouter) Close(_ context.Context, f upnp.Forward) error {
	r.calls = append(r.calls, "close "+f.Protocol)
	var kept []upnp.Forward
	for _, g := range r.list {
		if !g.Same(f) {
			kept = append(kept, g)
		}
	}
	r.list = kept
	return nil
}

func (r *fakeRouter) Reopen(_ context.Context, f upnp.Forward) error {
	r.calls = append(r.calls, "reopen "+f.InternalClient)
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
