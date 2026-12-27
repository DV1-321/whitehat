package contain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// fake is a firewall kept in memory. No test touches the real one.
type fake struct {
	own        []netip.Prefix
	gateways   []netip.Addr
	rules      map[string]Rule
	off        []string
	calls      []string
	failLook   bool
	failAdd    bool
	failRemove bool
	onAdd      func() // runs when Add is called, before anything is "changed"
}

func newFake() *fake {
	return &fake{
		own:      []netip.Prefix{netip.MustParsePrefix("192.168.1.20/24"), netip.MustParsePrefix("127.0.0.1/8")},
		gateways: []netip.Addr{netip.MustParseAddr("192.168.1.1")},
		rules:    map[string]Rule{},
	}
}

func (f *fake) Look(context.Context) (Facts, error) {
	if f.failLook {
		return Facts{}, errors.New("no answer")
	}
	facts := Facts{Own: f.own, Gateways: f.gateways, Profiles: 3, ProfilesOff: f.off}
	for _, r := range f.rules {
		facts.Rules = append(facts.Rules, r)
	}
	sort.Slice(facts.Rules, func(i, j int) bool { return facts.Rules[i].Name < facts.Rules[j].Name })
	return facts, nil
}

func (f *fake) Add(_ context.Context, a netip.Addr, in, out string) error {
	f.calls = append(f.calls, fmt.Sprintf("add %s %s %s", a, in, out))
	if f.onAdd != nil {
		f.onAdd()
	}
	if f.failAdd {
		return errors.New("access denied")
	}
	if in != "" {
		f.rules[in] = Rule{in, true, "Block", "Inbound", a.String()}
	}
	if out != "" {
		f.rules[out] = Rule{out, true, "Block", "Outbound", a.String()}
	}
	return nil
}

func (f *fake) Remove(_ context.Context, names []string) error {
	f.calls = append(f.calls, "remove "+strings.Join(names, ","))
	if f.failRemove {
		return errors.New("access denied")
	}
	for _, n := range names {
		delete(f.rules, n)
	}
	return nil
}

var (
	ctx = context.Background()
	t0  = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func read(t *testing.T, env string) record {
	t.Helper()
	var r record
	b, err := os.ReadFile(filepath.Join(env, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func plant(t *testing.T, env, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(env, FileName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func notes(st State) string { return strings.Join(st.Notes, "\n") }

func TestRefusals(t *testing.T) {
	never := []netip.Prefix{netip.MustParsePrefix("192.168.1.50/32"), netip.MustParsePrefix("10.9.0.0/24")}
	for _, c := range []struct{ addr, want string }{
		{"", "not an address"},
		{"2001:db8::1", "IPv6"},
		{"fe80::1", "IPv6"},
		{"::1", "IPv6"},
		{"::ffff:10.0.0.9", "not a plain IPv4"},
		{"127.0.0.1", "loopback"},
		{"127.8.8.8", "loopback"},
		{"0.0.0.0", "this network"},
		{"0.1.2.3", "this network"},
		{"169.254.7.7", "link-local"},
		{"224.0.0.251", "multicast"},
		{"239.255.255.250", "multicast"},
		{"255.255.255.255", "broadcast"},
		{"240.0.0.1", "reserved"},
		{"100.64.0.1", "Tailscale"},
		{"100.101.102.103", "Tailscale"},
		{"100.127.255.254", "Tailscale"},
		{"192.168.1.50", "never-block"},
		{"10.9.0.77", "never-block"},
		{"192.168.1.20", "own address"},
		{"192.168.1.1", "default gateway"},
		{"192.168.1.255", "network or broadcast"},
		{"192.168.1.0", "network or broadcast"},
	} {
		env, sys := t.TempDir(), newFake()
		var a netip.Addr
		if c.addr != "" {
			a = ip(c.addr)
		}
		_, err := Block(ctx, env, a, Options{Never: never, Sys: sys}, t0)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: want a refusal saying %q, got %v", c.addr, c.want, err)
		}
		if len(sys.calls) != 0 || len(sys.rules) != 0 {
			t.Errorf("%q: a refused address still reached the firewall: %v", c.addr, sys.calls)
		}
		if _, err := os.Stat(filepath.Join(env, FileName)); err == nil {
			t.Errorf("%q: a refusal wrote a record", c.addr)
		}
	}

	// Not knowing this computer's own addresses is a refusal too.
	sys := newFake()
	sys.own = nil
	if _, err := Block(ctx, t.TempDir(), ip("192.168.1.77"), Options{Sys: sys}, t0); err == nil || len(sys.calls) != 0 {
		t.Errorf("with own addresses unknown: %v %v", err, sys.calls)
	}
	sys = newFake()
	sys.failLook = true
	if _, err := Block(ctx, t.TempDir(), ip("192.168.1.77"), Options{Sys: sys}, t0); err == nil || len(sys.calls) != 0 {
		t.Errorf("with the firewall unreadable: %v %v", err, sys.calls)
	}
	// 100.63.x and 100.128.x are outside the Tailscale range.
	for _, s := range []string{"100.63.255.255", "100.128.0.1"} {
		if err := check(ip(s), nil); err != nil {
			t.Errorf("%s is not a tailnet address: %v", s, err)
		}
	}
}

func TestRuleNames(t *testing.T) {
	a := ip("10.0.0.9")
	if in, out := ruleName("in", a), ruleName("out", a); in != "whitehat-contain-in-10-0-0-9" || out != "whitehat-contain-out-10-0-0-9" {
		t.Fatalf("names %q %q", in, out)
	}
	if n := ruleName("in", ip("255.255.255.254")); n != "whitehat-contain-in-255-255-255-254" {
		t.Fatal(n)
	}
	if dir, got, ok := nameAddr("whitehat-contain-out-192-168-1-77"); !ok || dir != "out" || got != ip("192.168.1.77") {
		t.Fatalf("%v %v %v", dir, got, ok)
	}
	for _, bad := range []string{
		"", "whitehat-contain-in-10-0-0", "whitehat-contain-in-10-0-0-9-1", "whitehat-contain-in-010-0-0-9",
		"whitehat-contain-in-256-0-0-9", "whitehat-contain-both-10-0-0-9", "Whitehat-contain-in-10-0-0-9",
		"whitehat-contain-in-10-0-0-9 ", "whitehat-contain-in-10-0-0-9,CoreNet-DHCP-In", "whitehat-contain-in-10-0-0-9\nx",
		"whitehat-contain-in-10-0-0-*", "*", "CoreNet-DHCP-In", "whitehat-contain-in-10.0.0.9", "whitehat-contain-in-١٠-0-0-9",
	} {
		if _, _, ok := nameAddr(bad); ok {
			t.Errorf("%q passed for a rule name", bad)
		}
	}
}

func TestBlock(t *testing.T) {
	env, sys := t.TempDir(), newFake()
	a := ip("192.168.1.77")
	st, err := Block(ctx, env, a, Options{Sys: sys, For: 2 * time.Hour}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"add 192.168.1.77 whitehat-contain-in-192-168-1-77 whitehat-contain-out-192-168-1-77"}; fmt.Sprint(sys.calls) != fmt.Sprint(want) {
		t.Fatalf("calls %v", sys.calls)
	}
	in, out := sys.rules["whitehat-contain-in-192-168-1-77"], sys.rules["whitehat-contain-out-192-168-1-77"]
	if len(sys.rules) != 2 || in.Direction != "Inbound" || out.Direction != "Outbound" || in.Action != "Block" || out.Action != "Block" {
		t.Fatalf("rules %+v", sys.rules)
	}
	if st.Already || len(st.Blocks) != 1 || !st.Blocks[0].Confirmed || len(st.Notes) != 0 {
		t.Fatalf("state %+v", st)
	}
	rec := read(t, env)
	e := rec.Blocks[0]
	if len(rec.Blocks) != 1 || e.Address != "192.168.1.77" || e.In != in.Name || e.Out != out.Name || !e.At.Equal(t0) ||
		e.Until == nil || !e.Until.Equal(t0.Add(2*time.Hour)) || !e.Confirmed || e.Note != "" {
		t.Fatalf("record %+v", rec)
	}

	// Again: nothing is done, and it says the block was there.
	st, err = Block(ctx, env, a, Options{Sys: sys}, t0.Add(time.Minute))
	if err != nil || !st.Already || len(sys.calls) != 1 {
		t.Fatalf("second block: %v %+v %v", err, st, sys.calls)
	}
	if rec := read(t, env); len(rec.Blocks) != 1 || !rec.Blocks[0].At.Equal(t0) {
		t.Fatalf("the second call changed the entry: %+v", rec)
	}

	// A public address may be blocked, and with For 0 it has no end.
	if _, err := Block(ctx, env, ip("203.0.113.7"), Options{Sys: sys}, t0); err != nil {
		t.Fatal(err)
	}
	if rec := read(t, env); len(rec.Blocks) != 2 || rec.Blocks[1].Until != nil {
		t.Fatalf("record %+v", rec)
	}
}

// The record must say what is being tried before the firewall is touched,
// and must still say it when the command fails.
func TestRecordBeforeAct(t *testing.T) {
	env, sys := t.TempDir(), newFake()
	a := ip("192.168.1.77")
	seen := false
	sys.failAdd = true
	sys.onAdd = func() {
		rec := read(t, env)
		seen = len(rec.Blocks) == 1 && rec.Blocks[0].Address == "192.168.1.77" && !rec.Blocks[0].Confirmed &&
			rec.Blocks[0].In == ruleName("in", a) && rec.Blocks[0].Out == ruleName("out", a)
	}
	st, err := Block(ctx, env, a, Options{Sys: sys}, t0)
	if err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("a failed command must be reported: %v", err)
	}
	if !seen {
		t.Fatal("the record did not name the block when the command ran")
	}
	rec := read(t, env)
	if len(rec.Blocks) != 1 || rec.Blocks[0].Confirmed || !strings.Contains(rec.Blocks[0].Note, "access denied") {
		t.Fatalf("after the failure the record must say what was tried: %+v", rec)
	}
	if len(st.Blocks) != 1 || st.Blocks[0].Confirmed || !strings.Contains(notes(st), "no rule") {
		t.Fatalf("state %+v", st)
	}

	// The command "works" but the firewall does not show the rules.
	env, sys = t.TempDir(), newFake()
	lying := &liar{sys}
	if _, err := Block(ctx, env, a, Options{Sys: lying}, t0); err == nil || read(t, env).Blocks[0].Confirmed {
		t.Fatalf("rules that are not in the firewall were confirmed: %v", err)
	}
}

// liar reports success from Add and creates nothing.
type liar struct{ *fake }

func (l *liar) Add(context.Context, netip.Addr, string, string) error { return nil }

// A record that names any rule outside the fixed form is refused whole: undo
// removes nothing, and a block is not stopped by it.
func TestPlantedRecord(t *testing.T) {
	for name, content := range map[string]string{
		"foreign rule":      `{"blocks":[{"address":"10.0.0.9","rule_in":"CoreNet-DHCP-In","rule_out":"whitehat-contain-out-10-0-0-9"}]}`,
		"wildcard":          `{"blocks":[{"address":"10.0.0.9","rule_in":"*","rule_out":"*"}]}`,
		"another address":   `{"blocks":[{"address":"10.0.0.9","rule_in":"whitehat-contain-in-10-0-0-8","rule_out":"whitehat-contain-out-10-0-0-9"}]}`,
		"good one, bad one": `{"blocks":[{"address":"10.0.0.9","rule_in":"whitehat-contain-in-10-0-0-9","rule_out":"whitehat-contain-out-10-0-0-9"},{"address":"10.0.0.8","rule_in":"whitehat-contain-in-10-0-0-8","rule_out":"RemoteDesktop-UserMode-In-TCP"}]}`,
		"list in a name":    `{"blocks":[{"address":"10.0.0.9","rule_in":"whitehat-contain-in-10-0-0-9,CoreNet-DHCP-In","rule_out":"whitehat-contain-out-10-0-0-9"}]}`,
		"address not plain": `{"blocks":[{"address":"010.0.0.9","rule_in":"whitehat-contain-in-10-0-0-9","rule_out":"whitehat-contain-out-10-0-0-9"}]}`,
		"ipv6":              `{"blocks":[{"address":"::1","rule_in":"whitehat-contain-in-0-0-0-1","rule_out":"whitehat-contain-out-0-0-0-1"}]}`,
		"listed twice":      `{"blocks":[{"address":"10.0.0.9","rule_in":"whitehat-contain-in-10-0-0-9","rule_out":"whitehat-contain-out-10-0-0-9"},{"address":"10.0.0.9","rule_in":"whitehat-contain-in-10-0-0-9","rule_out":"whitehat-contain-out-10-0-0-9"}]}`,
		"not a record":      `{"blocks": "all of them"`,
		"names left out":    `{"blocks":[{"address":"10.0.0.9"}]}`,
	} {
		env, sys := t.TempDir(), newFake()
		// The firewall holds rules a planted record would like removed.
		sys.rules["CoreNet-DHCP-In"] = Rule{"CoreNet-DHCP-In", true, "Allow", "Inbound", "Any"}
		sys.Add(ctx, ip("10.0.0.9"), ruleName("in", ip("10.0.0.9")), ruleName("out", ip("10.0.0.9")))
		sys.calls = nil
		plant(t, env, content)

		if _, err := load(env); !errors.Is(err, ErrRecord) {
			t.Errorf("%s: the record was not refused: %v", name, err)
			continue
		}
		for _, target := range []*netip.Addr{nil, ptr(ip("10.0.0.9"))} {
			if _, err := Undo(ctx, env, target, sys, t0); !errors.Is(err, ErrRecord) {
				t.Errorf("%s: undo did not refuse: %v", name, err)
			}
		}
		if _, _, err := Expire(ctx, env, sys, t0.Add(100*time.Hour), nil); !errors.Is(err, ErrRecord) {
			t.Errorf("%s: expire did not refuse: %v", name, err)
		}
		if len(sys.calls) != 0 || len(sys.rules) != 3 {
			t.Errorf("%s: a refused record still changed the firewall: %v", name, sys.calls)
		}
		st, err := Status(ctx, env, sys)
		if err != nil || st.Refused == "" || len(st.Blocks) != 0 || len(st.Unrecorded) != 3 {
			t.Errorf("%s: status %+v %v", name, st, err)
		}

		// A planted record cannot stop a block.
		st, err = Block(ctx, env, ip("192.168.1.77"), Options{Sys: sys}, t0)
		if err != nil || st.Refused == "" || !sys.rules[ruleName("in", ip("192.168.1.77"))].Enabled {
			t.Errorf("%s: block after a refused record: %v %+v", name, err, st)
		}
		if _, err := os.Stat(filepath.Join(env, RefusedName)); err != nil {
			t.Errorf("%s: the refused record was not kept: %v", name, err)
		}
		// The new record comes from the firewall: both real blocks, nothing else.
		rec, err := load(env)
		if err != nil || len(rec.Blocks) != 2 || rec.find(ip("10.0.0.9")) < 0 || rec.find(ip("192.168.1.77")) < 0 {
			t.Errorf("%s: new record %+v %v", name, rec, err)
		}
		if _, ok := sys.rules["CoreNet-DHCP-In"]; !ok {
			t.Errorf("%s: a rule that is not whitehat's was removed", name)
		}
	}
}

func ptr(a netip.Addr) *netip.Addr { return &a }

// A record cannot fake containment: the firewall is asked.
func TestRecordSaysBlockedFirewallDoesNot(t *testing.T) {
	env, sys := t.TempDir(), newFake()
	a := ip("192.168.1.77")
	if _, err := Block(ctx, env, a, Options{Sys: sys}, t0); err != nil {
		t.Fatal(err)
	}
	// Someone with administrator rights deletes one rule, then both.
	delete(sys.rules, ruleName("out", a))
	st, err := Status(ctx, env, sys)
	if err != nil || st.Blocks[0].Confirmed || !strings.Contains(notes(st), "no rule whitehat-contain-out-192-168-1-77") {
		t.Fatalf("one rule gone: %+v %v", st, err)
	}
	if !read(t, env).Blocks[0].Confirmed {
		t.Fatal("status must not write the record")
	}
	delete(sys.rules, ruleName("in", a))
	st, _ = Status(ctx, env, sys)
	if st.Blocks[0].Confirmed || strings.Count(notes(st), "the firewall has no rule") != 2 {
		t.Fatalf("both rules gone: %+v", st)
	}
	// Block does not answer "already there": it makes the rules again.
	sys.calls = nil
	st, err = Block(ctx, env, a, Options{Sys: sys}, t0.Add(time.Hour))
	if err != nil || st.Already || len(sys.rules) != 2 || !st.Blocks[0].Confirmed || !strings.Contains(notes(st), "the rules are made now") {
		t.Fatalf("block over a false record: %v %+v", err, st)
	}

	// A rule that is there but disabled, or pointed elsewhere, is not a block.
	r := sys.rules[ruleName("in", a)]
	r.Enabled = false
	sys.rules[r.Name] = r
	if st, _ := Status(ctx, env, sys); st.Blocks[0].Confirmed || !strings.Contains(notes(st), "disabled or was changed") {
		t.Fatalf("disabled rule: %+v", st)
	}
	sys.calls = nil
	if st, err := Block(ctx, env, a, Options{Sys: sys}, t0); err != nil || st.Already || !sys.rules[r.Name].Enabled ||
		fmt.Sprint(sys.calls) != "[remove whitehat-contain-in-192-168-1-77 add 192.168.1.77 whitehat-contain-in-192-168-1-77 ]" {
		t.Fatalf("a disabled rule was not replaced: %v %v", err, sys.calls)
	}
	for _, change := range []func(*Rule){
		func(r *Rule) { r.Remote = "Any" },
		func(r *Rule) { r.Remote = "192.168.1.78" },
		func(r *Rule) { r.Action = "Allow" },
		func(r *Rule) { r.Direction = "Outbound" },
	} {
		r := sys.rules[ruleName("in", a)]
		change(&r)
		if (live{r.Name: r, ruleName("out", a): sys.rules[ruleName("out", a)]}).both(a) {
			t.Errorf("a changed rule passed for a block: %+v", r)
		}
	}

	// A planted record full of blocks that do not exist does not use up the limit.
	env, sys = t.TempDir(), newFake()
	var rec record
	for i := 0; i < MaxBlocks+4; i++ {
		rec.Blocks = append(rec.Blocks, entry(netip.AddrFrom4([4]byte{10, 1, 1, byte(i + 1)}), t0, 0, ""))
	}
	if err := save(env, rec, t0); err != nil {
		t.Fatal(err)
	}
	st, err = Block(ctx, env, a, Options{Sys: sys}, t0)
	if err != nil || len(st.Blocks) != 1 || !strings.Contains(notes(st), "the entry was dropped") {
		t.Fatalf("block with a record of false entries: %v %+v", err, st)
	}
}

func TestUndo(t *testing.T) {
	env, sys := t.TempDir(), newFake()
	a, b, c := ip("192.168.1.77"), ip("192.168.1.78"), ip("203.0.113.7")
	for _, x := range []netip.Addr{a, b, c} {
		if _, err := Block(ctx, env, x, Options{Sys: sys}, t0); err != nil {
			t.Fatal(err)
		}
	}
	// Other rules: one of Windows' own, one in whitehat's group that whitehat
	// did not make, and one of the fixed form that the record does not name.
	sys.rules["CoreNet-DHCP-In"] = Rule{"CoreNet-DHCP-In", true, "Allow", "Inbound", "Any"}
	sys.rules["let me in"] = Rule{"let me in", true, "Allow", "Inbound", "Any"}
	d := ip("10.0.0.9")
	sys.rules[ruleName("in", d)] = Rule{ruleName("in", d), true, "Block", "Inbound", "10.0.0.9"}
	sys.calls = nil

	if _, err := Undo(ctx, env, ptr(ip("192.168.1.99")), sys, t0); !errors.Is(err, ErrNotBlocked) || len(sys.calls) != 0 {
		t.Fatalf("undo of an address that is not blocked: %v %v", err, sys.calls)
	}
	sys.failLook = true
	if _, err := Undo(ctx, env, &d, sys, t0); err == nil || errors.Is(err, ErrNotBlocked) || len(sys.calls) != 0 {
		t.Fatalf("a firewall that could not be read was called free of the block: %v %v", err, sys.calls)
	}
	sys.failLook = false

	// One.
	st, err := Undo(ctx, env, &b, sys, t0)
	if err != nil || fmt.Sprint(sys.calls) != "[remove whitehat-contain-in-192-168-1-78,whitehat-contain-out-192-168-1-78]" {
		t.Fatalf("undo one: %v %v", err, sys.calls)
	}
	if len(st.Blocks) != 2 || len(read(t, env).Blocks) != 2 || len(sys.rules) != 7 {
		t.Fatalf("after undo one: %+v %v", st, sys.rules)
	}
	if fmt.Sprint(st.Unrecorded) != "[CoreNet-DHCP-In let me in whitehat-contain-in-10-0-0-9]" {
		t.Fatalf("unrecorded %v", st.Unrecorded)
	}

	// A failed removal keeps the entry, so it can be tried again.
	sys.failRemove = true
	if _, err := Undo(ctx, env, &a, sys, t0); err == nil || !strings.Contains(err.Error(), "access denied") || len(read(t, env).Blocks) != 2 {
		t.Fatalf("failed undo: %v", err)
	}
	sys.failRemove = false

	// One rule already deleted by hand: only the other is asked for.
	delete(sys.rules, ruleName("in", a))
	sys.calls = nil
	if _, err := Undo(ctx, env, &a, sys, t0); err != nil || fmt.Sprint(sys.calls) != "[remove whitehat-contain-out-192-168-1-77]" {
		t.Fatalf("undo with one rule gone: %v %v", err, sys.calls)
	}

	// All: only what the record names. The three other rules stay.
	if _, err := Block(ctx, env, a, Options{Sys: sys}, t0); err != nil {
		t.Fatal(err)
	}
	sys.calls = nil
	st, err = Undo(ctx, env, nil, sys, t0)
	if err != nil || len(st.Blocks) != 0 || len(read(t, env).Blocks) != 0 {
		t.Fatalf("undo all: %v %+v", err, st)
	}
	if fmt.Sprint(sys.calls) != "[remove whitehat-contain-in-192-168-1-77,whitehat-contain-out-192-168-1-77,whitehat-contain-in-203-0-113-7,whitehat-contain-out-203-0-113-7]" &&
		fmt.Sprint(sys.calls) != "[remove whitehat-contain-in-203-0-113-7,whitehat-contain-out-203-0-113-7,whitehat-contain-in-192-168-1-77,whitehat-contain-out-192-168-1-77]" {
		t.Fatalf("undo all removed %v", sys.calls)
	}
	for _, keep := range []string{"CoreNet-DHCP-In", "let me in", ruleName("in", d)} {
		if _, ok := sys.rules[keep]; !ok {
			t.Errorf("undo all removed %q, which the record does not name", keep)
		}
	}
	if len(sys.rules) != 3 {
		t.Errorf("rules left: %v", sys.rules)
	}
	if _, err := Undo(ctx, env, nil, sys, t0); err == nil {
		t.Error("undo with nothing recorded should say so")
	}

	// Asked for by its address, a block the record has lost comes off as well.
	e := ip("10.0.0.10")
	if err := sys.Add(ctx, e, ruleName("in", e), ruleName("out", e)); err != nil {
		t.Fatal(err)
	}
	if st, err := Undo(ctx, env, &e, sys, t0); err != nil || len(st.Gone) != 1 || st.Gone[0] != e || len(sys.rules) != 3 {
		t.Fatalf("undo of a block the record lost: %v %+v %v", err, st, sys.rules)
	}

	// Adopt takes the rule of the fixed form into the record.
	st, err = Adopt(ctx, env, sys, t0)
	if err != nil || len(st.Blocks) != 1 || st.Blocks[0].Address != "10.0.0.9" || st.Blocks[0].Confirmed {
		t.Fatalf("adopt: %v %+v", err, st)
	}
	if _, err := Undo(ctx, env, &d, sys, t0); err != nil || len(sys.rules) != 2 {
		t.Fatalf("undo after adopt: %v %v", err, sys.rules)
	}
}

// Asked for again, a block lasts as long as is asked now, and never shorter
// than it was to; undoing says which addresses are free again.
func TestBlockAgainLastsLonger(t *testing.T) {
	env, sys := t.TempDir(), newFake()
	a := ip("203.0.113.7")
	until := func() *time.Time { return read(t, env).Blocks[0].Until }
	block := func(at time.Time, d time.Duration) {
		t.Helper()
		if _, err := Block(ctx, env, a, Options{Sys: sys, For: d}, at); err != nil {
			t.Fatal(err)
		}
	}
	block(t0, 24*time.Hour)
	block(t0.Add(time.Hour), time.Hour)
	if u := until(); u == nil || !u.Equal(t0.Add(24*time.Hour)) {
		t.Errorf("made shorter: %v", u)
	}
	block(t0.Add(2*time.Hour), 24*time.Hour)
	if u := until(); u == nil || !u.Equal(t0.Add(26*time.Hour)) {
		t.Errorf("not made longer: %v", u)
	}
	block(t0.Add(3*time.Hour), 0)
	if u := until(); u != nil {
		t.Errorf("until undone, and it still ends: %v", u)
	}
	block(t0.Add(4*time.Hour), time.Hour)
	if u := until(); u != nil {
		t.Errorf("a block without an end was given one: %v", u)
	}
	if st, err := Undo(ctx, env, nil, sys, t0.Add(5*time.Hour)); err != nil || len(st.Gone) != 1 || st.Gone[0] != a {
		t.Errorf("undo: %v %+v", err, st)
	}
}

func TestExpire(t *testing.T) {
	env, sys := t.TempDir(), newFake()
	short, long, open := ip("192.168.1.77"), ip("192.168.1.78"), ip("192.168.1.79")
	Block(ctx, env, short, Options{Sys: sys, For: time.Hour}, t0)
	Block(ctx, env, long, Options{Sys: sys, For: 24 * time.Hour}, t0)
	Block(ctx, env, open, Options{Sys: sys}, t0)
	sys.calls = nil

	// A log that knows none of them (an earlier whitehat made them): all that
	// still run are said, and they end as the record has it.
	gone, found, err := Expire(ctx, env, sys, t0.Add(59*time.Minute), nil)
	if err != nil || len(gone) != 0 || len(found) != 3 || len(sys.calls) != 0 {
		t.Fatalf("before the time: %v %v %v %v", gone, found, err, sys.calls)
	}
	// The record is where others may write; the log has the last word.
	logged := map[netip.Addr]time.Time{short: t0.Add(2 * time.Hour), long: t0.Add(24 * time.Hour), open: {}}
	if gone, found, err := Expire(ctx, env, sys, t0.Add(time.Hour), logged); err != nil || len(gone) != 0 || len(found) != 0 || len(sys.calls) != 0 {
		t.Fatalf("the log said not yet: %v %v %v %v", gone, found, err, sys.calls)
	}
	gone, found, err = Expire(ctx, env, sys, t0.Add(time.Hour), nil)
	if err != nil || len(gone) != 1 || gone[0] != short || len(found) != 2 || fmt.Sprint(sys.calls) != "[remove whitehat-contain-in-192-168-1-77,whitehat-contain-out-192-168-1-77]" {
		t.Fatalf("at the time: %v %v %v %v", gone, found, err, sys.calls)
	}
	gone, _, err = Expire(ctx, env, sys, t0.Add(1000*time.Hour), nil)
	if err != nil || len(gone) != 1 || gone[0] != long {
		t.Fatalf("later: %v %v", gone, err)
	}
	// A block with no end stays until it is undone.
	if rec := read(t, env); len(rec.Blocks) != 1 || rec.Blocks[0].Address != "192.168.1.79" || len(sys.rules) != 2 {
		t.Fatalf("left: %+v %v", rec, sys.rules)
	}
	if gone, found, err := Expire(ctx, t.TempDir(), sys, t0, nil); err != nil || gone != nil || found != nil {
		t.Fatalf("no record: %v %v %v", gone, found, err)
	}
}

// Whoever can write in the environment folder can take a block out of the
// record, give it no end, or write one in that never was. The log decides.
func TestExpireGoesByTheLog(t *testing.T) {
	env, sys := t.TempDir(), newFake()
	lost, endless, never := ip("192.168.1.77"), ip("192.168.1.78"), ip("192.168.1.79")
	for _, a := range []netip.Addr{lost, endless} {
		if _, err := Block(ctx, env, a, Options{Sys: sys, For: time.Hour}, t0); err != nil {
			t.Fatal(err)
		}
	}
	names := func(a netip.Addr) string {
		return `"address":"` + a.String() + `","rule_in":"` + ruleName("in", a) + `","rule_out":"` + ruleName("out", a) + `"`
	}
	plant(t, env, `{"blocks":[{`+names(endless)+`,"at":"2026-12-04T12:00:00Z"},{`+names(never)+`,"at":"2026-12-04T12:00:00Z","until":"2026-12-04T13:00:00Z"}]}`)
	logged := map[netip.Addr]time.Time{lost: t0.Add(time.Hour), endless: t0.Add(time.Hour)}

	if gone, found, err := Expire(ctx, env, sys, t0.Add(59*time.Minute), logged); err != nil || len(gone)+len(found) != 0 || len(sys.rules) != 4 {
		t.Fatalf("before the time: %v %v %v", gone, found, err)
	}
	sys.failLook = true
	if gone, _, err := Expire(ctx, env, sys, t0.Add(time.Hour), logged); err == nil || len(gone) != 0 {
		t.Fatalf("a firewall that could not be read: %v %v", gone, err)
	}
	sys.failLook = false
	gone, found, err := Expire(ctx, env, sys, t0.Add(time.Hour), logged)
	if err != nil || len(gone) != 2 || slices.Contains(gone, never) || len(found) != 0 || len(sys.rules) != 0 {
		t.Fatalf("at the time: %v %v %v, rules left %v", gone, found, err, sys.rules)
	}
	if n := len(read(t, env).Blocks); n != 0 {
		t.Errorf("%d entries left in the record", n)
	}

	// Rules the record lost, blocked again for a time: it ends then, and not never.
	if err := sys.Add(ctx, never, ruleName("in", never), ruleName("out", never)); err != nil {
		t.Fatal(err)
	}
	if _, err := Block(ctx, env, never, Options{Sys: sys, For: time.Hour}, t0); err != nil {
		t.Fatal(err)
	}
	if u := read(t, env).Blocks[0].Until; u == nil || !u.Equal(t0.Add(time.Hour)) {
		t.Errorf("found in the firewall and blocked for an hour: until %v", u)
	}
}

func TestMaxBlocks(t *testing.T) {
	env, sys := t.TempDir(), newFake()
	for i := 0; i < MaxBlocks; i++ {
		if _, err := Block(ctx, env, netip.AddrFrom4([4]byte{10, 1, 1, byte(i + 1)}), Options{Sys: sys}, t0); err != nil {
			t.Fatal(i, err)
		}
	}
	sys.calls = nil
	extra := ip("10.1.1.200")
	if _, err := Block(ctx, env, extra, Options{Sys: sys}, t0); err == nil || !strings.Contains(err.Error(), "16") || len(sys.calls) != 0 {
		t.Fatalf("block %d: %v %v", MaxBlocks+1, err, sys.calls)
	}
	if len(read(t, env).Blocks) != MaxBlocks || len(sys.rules) != 2*MaxBlocks {
		t.Fatal("the refused block left something behind")
	}
	// One already blocked is still "already there", not a refusal.
	if st, err := Block(ctx, env, ip("10.1.1.3"), Options{Sys: sys}, t0); err != nil || !st.Already {
		t.Fatalf("already blocked at the limit: %v", err)
	}
	// Deleting the record does not get round the limit: the firewall is counted.
	os.Remove(filepath.Join(env, FileName))
	if _, err := Block(ctx, env, extra, Options{Sys: sys}, t0); err == nil {
		t.Fatal("the limit was passed by removing the record")
	}
	if _, err := Adopt(ctx, env, sys, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := Undo(ctx, env, ptr(ip("10.1.1.3")), sys, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := Block(ctx, env, extra, Options{Sys: sys}, t0); err != nil {
		t.Fatalf("after one was taken off: %v", err)
	}
}

// A block rule does nothing while the firewall is off; that is said, not fixed.
func TestFirewallOffIsReported(t *testing.T) {
	env, sys := t.TempDir(), newFake()
	sys.off = []string{"Public"}
	st, err := Block(ctx, env, ip("192.168.1.77"), Options{Sys: sys}, t0)
	if err != nil || fmt.Sprint(st.ProfilesOff) != "[Public]" || !strings.Contains(notes(st), "the firewall is off for Public") {
		t.Fatalf("%v %+v", err, st)
	}
	st, _ = Status(ctx, env, sys)
	if fmt.Sprint(st.ProfilesOff) != "[Public]" || len(sys.calls) != 1 {
		t.Fatalf("status %+v %v", st, sys.calls)
	}
	sys.failLook = true
	if st, err := Status(ctx, env, sys); err == nil || len(st.Blocks) != 1 {
		t.Fatalf("status with the firewall unreadable: %+v %v", st, err)
	}
}

func TestParseLook(t *testing.T) {
	f, err := parseLook("profile|True|Domain\r\nprofile|False|Private\r\nprofile|True|Public\r\ngateway|192.168.1.1\r\ngateway|0.0.0.0\r\ngateway|fe80::1\r\n" +
		"rule|True|Block|Inbound|192.168.1.77|whitehat-contain-in-192-168-1-77\r\nrule|False|Allow|Outbound|Any|odd|name\r\ndone\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if f.Profiles != 3 || fmt.Sprint(f.ProfilesOff) != "[Private]" || fmt.Sprint(f.Gateways) != "[192.168.1.1]" || len(f.Rules) != 2 {
		t.Fatalf("%+v", f)
	}
	if r := f.Rules[0]; r != (Rule{"whitehat-contain-in-192-168-1-77", true, "Block", "Inbound", "192.168.1.77"}) || !index(f).good("in", ip("192.168.1.77")) {
		t.Fatalf("%+v", r)
	}
	if r := f.Rules[1]; r.Name != "odd|name" || r.Enabled {
		t.Fatalf("%+v", r)
	}
	if _, err := parseLook("profile|True|Domain\n"); err == nil {
		t.Error("an answer that was cut short must not pass for \"no rules\"")
	}
	if _, err := parseLook("rule|True|Block\ndone\n"); err == nil {
		t.Error("a rule line that cannot be read must be an error")
	}
}

// A link planted where the record goes is replaced, never written through.
func TestSaveDoesNotFollowAPlantedLink(t *testing.T) {
	env, elsewhere := t.TempDir(), t.TempDir()
	victim := filepath.Join(elsewhere, "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(env, FileName)); err != nil {
		t.Skip("cannot make a symbolic link here:", err)
	}
	sys := newFake()
	if _, err := load(env); !errors.Is(err, ErrRecord) {
		t.Fatalf("a link was read as a record: %v", err)
	}
	if _, err := Block(ctx, env, ip("192.168.1.77"), Options{Sys: sys}, t0); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Fatalf("the save wrote through the link: %q", b)
	}
	if rec, err := load(env); err != nil || len(rec.Blocks) != 1 {
		t.Fatalf("record not saved: %+v %v", rec, err)
	}
}

// The commands may hold only what they need. This fails when someone adds a
// cmdlet, builds a command from pieces, or lets a value into the text.
func TestForbiddenShapes(t *testing.T) {
	allowed := map[string][]string{
		"look":   {"ForEach-Object", "Get-NetFirewallAddressFilter", "Get-NetFirewallProfile", "Get-NetFirewallRule", "Get-NetRoute"},
		"add":    {"New-NetFirewallRule"},
		"remove": {"Remove-NetFirewallRule"},
	}
	if len(scripts) != len(allowed) {
		t.Fatalf("the package has %d commands; this test knows %d", len(scripts), len(allowed))
	}
	cmdlet := regexp.MustCompile(`[A-Za-z]+-[A-Za-z]+`)
	// String building ("..." + $x), interpolation, sub-expressions, calls
	// into .NET, other programs, redirection, and anything that runs text.
	forbidden := regexp.MustCompile("(?i)" + `\+|"|` + "`" + `|&|\$\(|\[|::|>|<|%|\\|/c\b|\b(iex|cmd|netsh|sc|reg|powershell|pwsh|taskkill|schtasks|wmic)\b|Invoke|Expression|ScriptBlock|EncodedCommand|Start-|Stop-|Set-|Disable-|Enable-|Add-|Import-|-All\b|-PassThru|-DisplayGroup|-Group \$|-PolicyStore (?-i:[^A])|-Action (?-i:[^B])|-Action Bypass|-Direction \$|-Name '|-Name \*`)
	envVar := regexp.MustCompile(`\$env:[A-Za-z_]+`)
	knownEnv := map[string]bool{"$env:" + envAddr: true, "$env:" + envIn: true, "$env:" + envOut: true, "$env:" + envNames: true}
	for name, s := range scripts {
		got := map[string]bool{}
		for _, c := range cmdlet.FindAllString(s, -1) {
			got[c] = true
		}
		var list []string
		for c := range got {
			list = append(list, c)
		}
		sort.Strings(list)
		if fmt.Sprint(list) != fmt.Sprint(allowed[name]) {
			t.Errorf("%s uses %v; it may use exactly %v", name, list, allowed[name])
		}
		if m := forbidden.FindString(s); m != "" {
			t.Errorf("%s contains %q", name, m)
		}
		for _, v := range envVar.FindAllString(s, -1) {
			if !knownEnv[v] {
				t.Errorf("%s reads %s", name, v)
			}
		}
		if !strings.HasPrefix(s, "$ErrorActionPreference = 'Stop'\n") || !strings.HasSuffix(s, "\n'done'") {
			t.Errorf("%s must stop at the first error and say when it finished", name)
		}
	}
	// The command that reads changes nothing; the two that change do one thing each.
	if strings.Contains(psLook, "New-") || strings.Contains(psLook, "Remove-") || strings.Contains(psLook, "$env:") {
		t.Error("the reading command must change nothing and take no value")
	}
	if n := strings.Count(psAdd, "New-NetFirewallRule"); n != 2 ||
		strings.Count(psAdd, "-Action Block -RemoteAddress $env:"+envAddr+" ") != 2 ||
		strings.Count(psAdd, "-Group '"+Group+"'") != 2 ||
		!strings.Contains(psAdd, "-Name $env:"+envIn+" ") || !strings.Contains(psAdd, "-Name $env:"+envOut+" ") ||
		!strings.Contains(psAdd, "-Direction Inbound") || !strings.Contains(psAdd, "-Direction Outbound") {
		t.Error("the add command must create exactly one inbound and one outbound block rule for the one address")
	}
	if strings.Count(psRemove, "Remove-NetFirewallRule") != 1 || !strings.Contains(psRemove, "Remove-NetFirewallRule -Name $n }") ||
		!strings.Contains(psRemove, "foreach ($n in ($env:"+envNames+" -split ','))") {
		t.Error("the remove command must remove by exact name only")
	}
	if !strings.Contains(psLook, "Get-NetFirewallRule -Group '"+Group+"'") {
		t.Error("the reading command must ask for whitehat's group by its fixed name")
	}

	// The Go side: the commands are constants, and the only thing that runs
	// them is given one of them by name.
	src, err := os.ReadFile("contain.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), `"os/exec"`) || regexp.MustCompile(`(?m)^\s*(var\s+)?ps[A-Z]\w*\s*(:?=|\+=)[^=]`).FindString(strings.SplitN(string(src), "\nvar scripts", 2)[1]) != "" {
		t.Error("contain.go must not run anything, and the commands must stay constants")
	}
	if !regexp.MustCompile("(?s)\nconst \\(\n.*\tpsLook = `.*\tpsAdd = `.*\tpsRemove = `[^`]*`\n\\)\n").MatchString(string(src)) {
		t.Error("the commands must be declared in one const block")
	}
	win, err := os.ReadFile("contain_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(win), "exec.Command") != 1 || !strings.Contains(string(win), `"-NoProfile", "-NonInteractive", "-Command", winps.Prefix+command)`) {
		t.Error("contain_windows.go must start PowerShell in exactly one place")
	}
	calls := regexp.MustCompile(`\bps\(ctx, ([^,)]*)`).FindAllStringSubmatch(string(win), -1)
	if len(calls) != 3 {
		t.Errorf("contain_windows.go runs %d commands; this test knows 3", len(calls))
	}
	for _, c := range calls {
		if c[1] != "psLook" && c[1] != "psAdd" && c[1] != "psRemove" {
			t.Errorf("contain_windows.go runs %q, which is not one of the fixed commands", c[1])
		}
	}
	// No "end a process" here, by decision.
	for _, f := range [][]byte{src, win} {
		if m := regexp.MustCompile(`(?i)Stop-Process|taskkill|TerminateProcess|\.Kill\(`).Find(f); m != nil {
			t.Errorf("the package must not end processes: found %q", m)
		}
	}
}
