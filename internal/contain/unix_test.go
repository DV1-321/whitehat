package contain

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
)

// These tests run on every system, Windows too: the Linux and macOS
// firewalls are driven here through a recording fake instead of nft,
// iptables and pfctl. The outputs below are what those programs print.

// fakeRun records every command and answers from recorded output.
type fakeRun struct {
	argvs   [][]string
	calls   []string            // each command, its argv joined by spaces
	stdins  map[int]string      // call number → what was written to its standard input
	answers map[string][]string // command → its standard output, one per call; the last one repeats
	stderr  map[string]string
	fail    map[string]bool // command → it fails
}

func newFakeRun() *fakeRun {
	return &fakeRun{stdins: map[int]string{}, answers: map[string][]string{}, stderr: map[string]string{}, fail: map[string]bool{}}
}

func (f *fakeRun) run(_ context.Context, stdin string, argv ...string) (string, string, error) {
	key := strings.Join(argv, " ")
	if stdin != "" {
		f.stdins[len(f.calls)] = stdin
	}
	f.argvs = append(f.argvs, append([]string(nil), argv...))
	f.calls = append(f.calls, key)
	if f.fail[key] {
		return "", "it did not work", errors.New(key + " did not work")
	}
	out := ""
	if a := f.answers[key]; len(a) > 0 {
		out = a[0]
		if len(a) > 1 {
			f.answers[key] = a[1:]
		}
	}
	return out, f.stderr[key], nil
}

func (f *fakeRun) say(cmd string, outs ...string) { f.answers[cmd] = outs }

// memTokens keeps the pf token in memory.
type memTokens struct {
	token          string
	saved, dropped int
}

func (m *memTokens) load() (string, bool) { return m.token, m.token != "" }
func (m *memTokens) save(t string) error  { m.token = t; m.saved++; return nil }
func (m *memTokens) drop()                { m.token = ""; m.dropped++ }

// unixOn is a Linux or macOS system with this firewall, run as root, on the
// network 192.0.2.0/24 with the gateway 192.0.2.1.
func unixOn(fw firewall) unixSystem {
	return unixSystem{
		fw:       fw,
		root:     func() bool { return true },
		own:      func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("192.0.2.20/24")}, nil },
		gateways: func(context.Context) ([]netip.Addr, error) { return []netip.Addr{ip("192.0.2.1")}, nil },
	}
}

func joined(argv []string) string { return strings.Join(argv, " ") }

func wantCalls(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("commands:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// ---- nftables ----

const (
	nftBin = "/usr/sbin/nft"

	nftTablesWithout = `{"nftables": [{"metainfo": {"version": "1.0.6", "release_name": "Lester Gooch #5", "json_schema_version": 1}}, {"table": {"family": "inet", "name": "filter", "handle": 1}}, {"table": {"family": "ip", "name": "whitehat_contain", "handle": 3}}]}`
	nftTablesWith    = `{"nftables": [{"metainfo": {"version": "1.0.6", "release_name": "Lester Gooch #5", "json_schema_version": 1}}, {"table": {"family": "inet", "name": "filter", "handle": 1}}, {"table": {"family": "inet", "name": "whitehat_contain", "handle": 7}}]}`

	nftChainsJSON = `{"table": {"family": "inet", "name": "whitehat_contain", "handle": 7}}, ` +
		`{"chain": {"family": "inet", "table": "whitehat_contain", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": -10, "policy": "accept"}}, ` +
		`{"chain": {"family": "inet", "table": "whitehat_contain", "name": "output", "handle": 2, "type": "filter", "hook": "output", "prio": -10, "policy": "accept"}}`
	nftRuleIn  = `{"rule": {"family": "inet", "table": "whitehat_contain", "chain": "input", "handle": 4, "comment": "whitehat-contain-in-203-0-113-7", "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "203.0.113.7"}}, {"drop": null}]}}`
	nftRuleOut = `{"rule": {"family": "inet", "table": "whitehat_contain", "chain": "output", "handle": 5, "comment": "whitehat-contain-out-203-0-113-7", "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "203.0.113.7"}}, {"drop": null}]}}`
	nftMeta    = `{"metainfo": {"version": "1.0.6", "release_name": "Lester Gooch #5", "json_schema_version": 1}}`
)

func nftTableJSON(rules ...string) string {
	parts := append([]string{nftMeta, nftChainsJSON}, rules...)
	return `{"nftables": [` + strings.Join(parts, ", ") + `]}`
}

const (
	cmdNftTables = nftBin + " -j list tables"
	cmdNftTable  = nftBin + " -j list table inet whitehat_contain"
)

func TestNftArgv(t *testing.T) {
	n := nftFirewall{bin: nftBin}
	a := ip("203.0.113.7")
	for _, c := range []struct {
		got  []string
		want string
	}{
		{n.argvListTables(), `["/usr/sbin/nft" "-j" "list" "tables"]`},
		{n.argvListTable(), `["/usr/sbin/nft" "-j" "list" "table" "inet" "whitehat_contain"]`},
		{n.argvSetup(), `["/usr/sbin/nft" "-f" "-"]`},
		{n.argvAdd("in", a), `["/usr/sbin/nft" "add" "rule" "inet" "whitehat_contain" "input" "ip" "saddr" "203.0.113.7" "drop" "comment" "\"whitehat-contain-in-203-0-113-7\""]`},
		{n.argvAdd("out", a), `["/usr/sbin/nft" "add" "rule" "inet" "whitehat_contain" "output" "ip" "daddr" "203.0.113.7" "drop" "comment" "\"whitehat-contain-out-203-0-113-7\""]`},
		{n.argvDelete("output", 5), `["/usr/sbin/nft" "delete" "rule" "inet" "whitehat_contain" "output" "handle" "5"]`},
		{n.argvDeleteTable(), `["/usr/sbin/nft" "delete" "table" "inet" "whitehat_contain"]`},
	} {
		if got := fmt.Sprintf("%q", c.got); got != c.want {
			t.Errorf("argv %s, want %s", got, c.want)
		}
	}
	if !strings.Contains(nftSetup, "type filter hook input priority -10; policy accept;") ||
		!strings.Contains(nftSetup, "type filter hook output priority -10; policy accept;") || strings.Contains(nftSetup, "drop") {
		t.Errorf("setup text %q", nftSetup)
	}
}

func TestNftLook(t *testing.T) {
	r := newFakeRun()
	r.say(cmdNftTables, nftTablesWith)
	r.say(cmdNftTable, nftTableJSON(nftRuleIn, nftRuleOut))
	f, err := unixOn(nftFirewall{bin: nftBin, run: r.run}).Look(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a := ip("203.0.113.7")
	l := index(f)
	if !l.good("in", a) || !l.good("out", a) || len(f.Rules) != 2 || f.Profiles != 1 || len(f.Notes) != 0 {
		t.Fatalf("facts %+v", f)
	}
	if want := (Rule{Name: "whitehat-contain-in-203-0-113-7", Enabled: true, Action: "Block", Direction: "Inbound", Remote: "203.0.113.7"}); f.Rules[0] != want {
		t.Fatalf("rule %+v", f.Rules[0])
	}
	if fmt.Sprint(f.Gateways) != "[192.0.2.1]" || len(f.Own) != 1 {
		t.Fatalf("own %v gateways %v", f.Own, f.Gateways)
	}
	st := report(record{Blocks: []Entry{entry(a, t0, 0, "")}}, f)
	if !st.Blocks[0].Confirmed || len(st.Notes) != 0 {
		t.Fatalf("state %+v", st)
	}
}

// A table that is not there is no rules: nft is not asked for it.
func TestNftMissingTable(t *testing.T) {
	r := newFakeRun()
	r.say(cmdNftTables, nftTablesWithout) // an "ip whitehat_contain" is not whitehat's
	n := nftFirewall{bin: nftBin, run: r.run}
	f, err := n.look(ctx)
	if err != nil || len(f.Rules) != 0 || len(f.Notes) != 0 {
		t.Fatalf("%+v %v", f, err)
	}
	wantCalls(t, r.calls, cmdNftTables)
	r.calls = nil
	if err := n.remove(ctx, []string{ruleName("in", ip("203.0.113.7"))}); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, r.calls, cmdNftTables)

	// An nft that cannot print JSON is an error, not "nothing blocked".
	r.say(cmdNftTables, "Error: JSON support not compiled-in")
	if _, err := n.look(ctx); err == nil {
		t.Fatal("an answer that is not JSON passed")
	}
}

// A rule that is not exactly whitehat's, or that is not reached, is not a block.
func TestNftChanged(t *testing.T) {
	a := ip("203.0.113.7")
	accept := strings.Replace(nftRuleIn, `{"drop": null}`, `{"accept": null}`, 1)
	counter := strings.Replace(nftRuleIn, `{"drop": null}`, `{"counter": {"packets": 0, "bytes": 0}}, {"drop": null}`, 1)
	prefix := strings.Replace(nftRuleIn, `"right": "203.0.113.7"`, `"right": {"prefix": {"addr": "203.0.113.0", "len": 24}}`, 1)
	wrongField := strings.Replace(nftRuleIn, `"saddr"`, `"daddr"`, 1)
	notEqual := strings.Replace(nftRuleIn, `"op": "=="`, `"op": "!="`, 1)
	for name, rule := range map[string]string{"accept": accept, "counter": counter, "prefix": prefix, "wrong field": wrongField, "not equal": notEqual} {
		v, err := parseNftTable(nftTableJSON(rule, nftRuleOut))
		if err != nil {
			t.Fatal(err)
		}
		if l := index(v.facts()); l.good("in", a) || !l.good("out", a) {
			t.Errorf("%s: a changed rule passed for a block, or the other did not: %+v", name, v.facts().Rules)
		}
	}

	// The input chain lost its hook: its rules are never reached.
	unhooked := strings.Replace(nftTableJSON(nftRuleIn, nftRuleOut), `"type": "filter", "hook": "input", `, ``, 1)
	v, err := parseNftTable(unhooked)
	if err != nil {
		t.Fatal(err)
	}
	f := v.facts()
	if l := index(f); l.good("in", a) || !l.good("out", a) || !strings.Contains(strings.Join(f.Notes, "\n"), `no working chain "input"`) {
		t.Fatalf("unhooked chain: %+v", f)
	}

	// A rule whitehat did not make is named for what it is and left alone.
	foreign := `{"rule": {"family": "inet", "table": "whitehat_contain", "chain": "input", "handle": 9, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}, {"accept": null}]}}`
	v, _ = parseNftTable(nftTableJSON(nftRuleIn, nftRuleOut, foreign))
	st := report(record{Blocks: []Entry{entry(a, t0, 0, "")}}, v.facts())
	if !st.Blocks[0].Confirmed || fmt.Sprint(st.Unrecorded) != "[nft rule handle 9 in chain input]" ||
		!strings.Contains(notes(st), `in whitehat's nftables table "inet whitehat_contain" that whitehat did not make`) {
		t.Fatalf("foreign rule: %+v", st)
	}
	drop := strings.Replace(nftTableJSON(nftRuleIn), `"policy": "accept"}}, {"chain"`, `"policy": "drop"}}, {"chain"`, 1)
	if v, _ := parseNftTable(drop); !strings.Contains(strings.Join(v.facts().Notes, "\n"), "policy drop") {
		t.Fatalf("policy drop not said: %+v", v.facts())
	}
}

// Block and Undo through the nftables firewall, command by command.
func TestNftBlockAndUndo(t *testing.T) {
	r := newFakeRun()
	r.say(cmdNftTables, nftTablesWithout, nftTablesWith, nftTablesWith, nftTablesWith, nftTablesWith, nftTablesWithout)
	r.say(cmdNftTable, nftTableJSON(nftRuleIn, nftRuleOut), nftTableJSON(nftRuleIn, nftRuleOut), nftTableJSON(nftRuleIn, nftRuleOut), nftTableJSON())
	sys := unixOn(nftFirewall{bin: nftBin, run: r.run})
	env, a := t.TempDir(), ip("203.0.113.7")

	st, err := Block(ctx, env, a, Options{Sys: sys}, t0)
	if err != nil || len(st.Blocks) != 1 || !st.Blocks[0].Confirmed || len(st.Notes) != 0 {
		t.Fatalf("block: %v %+v", err, st)
	}
	wantCalls(t, r.calls,
		cmdNftTables,
		nftBin+" -f -",
		nftBin+` add rule inet whitehat_contain input ip saddr 203.0.113.7 drop comment "whitehat-contain-in-203-0-113-7"`,
		nftBin+` add rule inet whitehat_contain output ip daddr 203.0.113.7 drop comment "whitehat-contain-out-203-0-113-7"`,
		cmdNftTables, cmdNftTable)
	if r.stdins[1] != nftSetup || len(r.stdins) != 1 {
		t.Fatalf("standard input %q", r.stdins)
	}

	r.calls = nil
	st, err = Undo(ctx, env, &a, sys, t0)
	if err != nil || len(st.Blocks) != 0 || len(read(t, env).Blocks) != 0 {
		t.Fatalf("undo: %v %+v", err, st)
	}
	wantCalls(t, r.calls,
		cmdNftTables, cmdNftTable, // remove looks
		cmdNftTables, cmdNftTable, // the firewall finds the handles
		nftBin+" delete rule inet whitehat_contain input handle 4",
		nftBin+" delete rule inet whitehat_contain output handle 5",
		cmdNftTables, cmdNftTable, // the table is empty now
		nftBin+" delete table inet whitehat_contain",
		cmdNftTables) // remove reads back: nothing is left
}

// ---- iptables ----

const (
	iptBin  = "/usr/sbin/iptables"
	cmdIptS = iptBin + " -w -S"

	iptListing = `-P INPUT ACCEPT
-P FORWARD DROP
-P OUTPUT ACCEPT
-N DOCKER
-N WHITEHAT-CONTAIN
-A INPUT -j WHITEHAT-CONTAIN
-A INPUT -i lo -j ACCEPT
-A FORWARD -j DOCKER
-A OUTPUT -j WHITEHAT-CONTAIN
-A WHITEHAT-CONTAIN -s 203.0.113.7/32 -m comment --comment whitehat-contain-in-203-0-113-7 -j DROP
-A WHITEHAT-CONTAIN -d 203.0.113.7/32 -m comment --comment whitehat-contain-out-203-0-113-7 -j DROP
`
	iptNoChain = `-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-A INPUT -i lo -j ACCEPT
`
	iptEmptyChain = `-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-N WHITEHAT-CONTAIN
-A INPUT -j WHITEHAT-CONTAIN
-A OUTPUT -j WHITEHAT-CONTAIN
`
)

func TestIptablesArgv(t *testing.T) {
	x := iptFirewall{bin: iptBin}
	a := ip("203.0.113.7")
	for _, c := range []struct {
		got  []string
		want string
	}{
		{x.argvList(), `["/usr/sbin/iptables" "-w" "-S"]`},
		{x.argvNewChain(), `["/usr/sbin/iptables" "-w" "-N" "WHITEHAT-CONTAIN"]`},
		{x.argvDropChain(), `["/usr/sbin/iptables" "-w" "-X" "WHITEHAT-CONTAIN"]`},
		{x.argvJump("-C", "INPUT"), `["/usr/sbin/iptables" "-w" "-C" "INPUT" "-j" "WHITEHAT-CONTAIN"]`},
		{x.argvJump("-I", "OUTPUT"), `["/usr/sbin/iptables" "-w" "-I" "OUTPUT" "-j" "WHITEHAT-CONTAIN"]`},
		{x.argvRule("-A", "in", a), `["/usr/sbin/iptables" "-w" "-A" "WHITEHAT-CONTAIN" "-s" "203.0.113.7" "-m" "comment" "--comment" "whitehat-contain-in-203-0-113-7" "-j" "DROP"]`},
		{x.argvRule("-D", "out", a), `["/usr/sbin/iptables" "-w" "-D" "WHITEHAT-CONTAIN" "-d" "203.0.113.7" "-m" "comment" "--comment" "whitehat-contain-out-203-0-113-7" "-j" "DROP"]`},
	} {
		if got := fmt.Sprintf("%q", c.got); got != c.want {
			t.Errorf("argv %s, want %s", got, c.want)
		}
	}
}

func TestIptablesLook(t *testing.T) {
	a := ip("203.0.113.7")
	r := newFakeRun()
	r.say(cmdIptS, iptListing)
	f, err := unixOn(iptFirewall{bin: iptBin, run: r.run}).Look(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if l := index(f); !l.good("in", a) || !l.good("out", a) || len(f.Rules) != 2 || len(f.Notes) != 0 {
		t.Fatalf("facts %+v", f)
	}
	wantCalls(t, r.calls, cmdIptS)

	// No chain: no rules.
	if f := parseIptables(iptNoChain).facts(); len(f.Rules) != 0 || len(f.Notes) != 0 {
		t.Fatalf("no chain: %+v", f)
	}
	// OUTPUT no longer jumps to the chain: the outbound block is not reached.
	noOut := strings.Replace(iptListing, "-A OUTPUT -j WHITEHAT-CONTAIN\n", "", 1)
	f = parseIptables(noOut).facts()
	if l := index(f); !l.good("in", a) || l.good("out", a) || !strings.Contains(strings.Join(f.Notes, "\n"), "OUTPUT does not jump") {
		t.Fatalf("no OUTPUT jump: %+v", f)
	}
	// A jump with a condition does not count.
	f = parseIptables(strings.Replace(iptListing, "-A INPUT -j WHITEHAT-CONTAIN", "-A INPUT -i eth1 -j WHITEHAT-CONTAIN", 1)).facts()
	if index(f).good("in", a) {
		t.Fatal("a jump for one interface passed for the jump")
	}
	// Changed rules, and one whitehat did not make, with a quoted comment.
	changed := iptListing +
		"-A WHITEHAT-CONTAIN -s 203.0.113.8/32 -m comment --comment whitehat-contain-in-203-0-113-8 -j ACCEPT\n" +
		"-A WHITEHAT-CONTAIN -s 203.0.113.9/32 -p tcp -m comment --comment whitehat-contain-in-203-0-113-9 -j DROP\n" +
		`-A WHITEHAT-CONTAIN -s 198.51.100.0/24 -m comment --comment "added by \"hand\"" -j DROP` + "\n"
	f = parseIptables(changed).facts()
	l := index(f)
	if l.good("in", ip("203.0.113.8")) || l.good("in", ip("203.0.113.9")) || !l.good("in", a) {
		t.Fatalf("changed rules: %+v", f.Rules)
	}
	if _, ok := l[`added by "hand"`]; !ok {
		t.Fatalf("quoted comment: %+v", f.Rules)
	}
}

func TestIptablesAddAndRemove(t *testing.T) {
	a := ip("203.0.113.7")
	r := newFakeRun()
	r.say(cmdIptS, iptNoChain)
	x := iptFirewall{bin: iptBin, run: r.run}
	for _, c := range []string{"-C INPUT -j WHITEHAT-CONTAIN", "-C OUTPUT -j WHITEHAT-CONTAIN",
		"-C WHITEHAT-CONTAIN -s 203.0.113.7 -m comment --comment whitehat-contain-in-203-0-113-7 -j DROP",
		"-C WHITEHAT-CONTAIN -d 203.0.113.7 -m comment --comment whitehat-contain-out-203-0-113-7 -j DROP"} {
		r.fail[iptBin+" -w "+c] = true // not there yet
	}
	if err := x.add(ctx, a, ruleName("in", a), ruleName("out", a)); err != nil {
		t.Fatal(err)
	}
	p := iptBin + " -w "
	wantCalls(t, r.calls, cmdIptS,
		p+"-N WHITEHAT-CONTAIN",
		p+"-C INPUT -j WHITEHAT-CONTAIN", p+"-I INPUT -j WHITEHAT-CONTAIN",
		p+"-C WHITEHAT-CONTAIN -s 203.0.113.7 -m comment --comment whitehat-contain-in-203-0-113-7 -j DROP",
		p+"-A WHITEHAT-CONTAIN -s 203.0.113.7 -m comment --comment whitehat-contain-in-203-0-113-7 -j DROP",
		p+"-C OUTPUT -j WHITEHAT-CONTAIN", p+"-I OUTPUT -j WHITEHAT-CONTAIN",
		p+"-C WHITEHAT-CONTAIN -d 203.0.113.7 -m comment --comment whitehat-contain-out-203-0-113-7 -j DROP",
		p+"-A WHITEHAT-CONTAIN -d 203.0.113.7 -m comment --comment whitehat-contain-out-203-0-113-7 -j DROP")

	// Already there: the checks pass and nothing is made twice.
	r = newFakeRun()
	r.say(cmdIptS, iptListing)
	x.run = r.run
	if err := x.add(ctx, a, ruleName("in", a), ""); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, r.calls, cmdIptS, p+"-C INPUT -j WHITEHAT-CONTAIN",
		p+"-C WHITEHAT-CONTAIN -s 203.0.113.7 -m comment --comment whitehat-contain-in-203-0-113-7 -j DROP")

	// The last block goes, and with it the chain and its jumps.
	r = newFakeRun()
	r.say(cmdIptS, iptListing, iptEmptyChain)
	x.run = r.run
	if err := x.remove(ctx, []string{ruleName("in", a), ruleName("out", a)}); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, r.calls, cmdIptS,
		p+"-D WHITEHAT-CONTAIN -s 203.0.113.7 -m comment --comment whitehat-contain-in-203-0-113-7 -j DROP",
		p+"-D WHITEHAT-CONTAIN -d 203.0.113.7 -m comment --comment whitehat-contain-out-203-0-113-7 -j DROP",
		cmdIptS,
		p+"-D INPUT -j WHITEHAT-CONTAIN", p+"-D OUTPUT -j WHITEHAT-CONTAIN", p+"-X WHITEHAT-CONTAIN")

	// A failed -D is reported.
	r = newFakeRun()
	r.say(cmdIptS, iptListing)
	r.fail[p+"-D WHITEHAT-CONTAIN -s 203.0.113.7 -m comment --comment whitehat-contain-in-203-0-113-7 -j DROP"] = true
	x.run = r.run
	if err := x.remove(ctx, []string{ruleName("in", a)}); err == nil {
		t.Fatal("a failed removal was not reported")
	}
}

// ---- pf ----

const (
	pfInfoOn = `Status: Enabled for 0 days 00:03:12           Debug: Urgent

State Table                          Total             Rate
  current entries                       12
  searches                            4821           25.1/s
`
	pfInfoOff = `Status: Disabled for 0 days 00:00:00          Debug: Urgent

State Table                          Total             Rate
  current entries                        0
`
	pfMainRules = `scrub-anchor "com.apple/*" all fragment reassemble
anchor "com.apple/*" all
`
	pfAnchorsWithout = `  com.apple
  com.apple/200.AirDrop
  com.apple/200.AirDrop/Bonjour
  com.apple/250.ApplicationFirewall
`
	pfAnchorsWith = pfAnchorsWithout + "  com.apple/000.whitehat-contain\n"
	pfAnchorRules = `block drop quick from <whitehat_contain> to any
block drop quick from any to <whitehat_contain>
`
	pfTablesOut = "whitehat_contain\n"
	pfShowBoth  = "   198.51.100.23\n   203.0.113.7\n"
	pfShowOne   = "   203.0.113.7\n"
	pfEnableErr = "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 10168248592620580443\n"

	cmdPfInfo    = "/sbin/pfctl -s info"
	cmdPfMain    = "/sbin/pfctl -s rules"
	cmdPfAnchors = "/sbin/pfctl -v -s Anchors"
	cmdPfRules   = "/sbin/pfctl -a com.apple/000.whitehat-contain -s rules"
	cmdPfTables  = "/sbin/pfctl -a com.apple/000.whitehat-contain -s Tables"
	cmdPfShow    = "/sbin/pfctl -a com.apple/000.whitehat-contain -t whitehat_contain -T show"
	cmdPfEnable  = "/sbin/pfctl -E"
)

var pfViewCalls = []string{cmdPfInfo, cmdPfMain, cmdPfAnchors, cmdPfRules, cmdPfTables, cmdPfShow}

// pfWorking is pf on, whitehat's rules loaded, and the table holding show.
func pfWorking(show ...string) *fakeRun {
	r := newFakeRun()
	r.say(cmdPfInfo, pfInfoOn)
	r.say(cmdPfMain, pfMainRules)
	r.say(cmdPfAnchors, pfAnchorsWith)
	r.say(cmdPfRules, pfAnchorRules)
	r.say(cmdPfTables, pfTablesOut)
	r.say(cmdPfShow, show...)
	r.stderr[cmdPfEnable] = pfEnableErr
	return r
}

func TestPfArgv(t *testing.T) {
	var p pfFirewall
	for _, c := range []struct {
		got  []string
		want string
	}{
		{p.argvInfo(), `["/sbin/pfctl" "-s" "info"]`},
		{p.argvMain(), `["/sbin/pfctl" "-s" "rules"]`},
		{p.argvAnchors(), `["/sbin/pfctl" "-v" "-s" "Anchors"]`},
		{p.argvRules(), `["/sbin/pfctl" "-a" "com.apple/000.whitehat-contain" "-s" "rules"]`},
		{p.argvTables(), `["/sbin/pfctl" "-a" "com.apple/000.whitehat-contain" "-s" "Tables"]`},
		{p.argvShow(), `["/sbin/pfctl" "-a" "com.apple/000.whitehat-contain" "-t" "whitehat_contain" "-T" "show"]`},
		{p.argvLoad(), `["/sbin/pfctl" "-a" "com.apple/000.whitehat-contain" "-f" "-"]`},
		{p.argvTable("add", ip("203.0.113.7")), `["/sbin/pfctl" "-a" "com.apple/000.whitehat-contain" "-t" "whitehat_contain" "-T" "add" "203.0.113.7"]`},
		{p.argvTable("delete", ip("198.51.100.23"), ip("203.0.113.7")), `["/sbin/pfctl" "-a" "com.apple/000.whitehat-contain" "-t" "whitehat_contain" "-T" "delete" "198.51.100.23" "203.0.113.7"]`},
		{p.argvFlush(), `["/sbin/pfctl" "-a" "com.apple/000.whitehat-contain" "-F" "rules"]`},
		{p.argvKill(), `["/sbin/pfctl" "-a" "com.apple/000.whitehat-contain" "-t" "whitehat_contain" "-T" "kill"]`},
		{p.argvEnable(), `["/sbin/pfctl" "-E"]`},
		{p.argvRelease("10168248592620580443"), `["/sbin/pfctl" "-X" "10168248592620580443"]`},
	} {
		if got := fmt.Sprintf("%q", c.got); got != c.want {
			t.Errorf("argv %s, want %s", got, c.want)
		}
	}
	if pfRuleset != "table <whitehat_contain> persist\nblock drop quick from <whitehat_contain> to any\nblock drop quick from any to <whitehat_contain>\n" {
		t.Errorf("ruleset %q", pfRuleset)
	}
	for out, want := range map[string]string{
		pfEnableErr:                    "10168248592620580443",
		"pf enabled\nToken : 42\n":     "42",
		"Token : 99999999999999999999": "", // more than 64 bits
		"Token : 12a\n":                "",
		"Token : -1\n":                 "",
		"pf enabled\n":                 "",
	} {
		if got, _ := parsePfToken(out); got != want {
			t.Errorf("token of %q: %q, want %q", out, got, want)
		}
	}
}

func TestPfLook(t *testing.T) {
	a, b := ip("203.0.113.7"), ip("198.51.100.23")
	r := pfWorking(pfShowBoth)
	f, err := unixOn(pfFirewall{run: r.run, tokens: &memTokens{}}).Look(ctx)
	if err != nil {
		t.Fatal(err)
	}
	l := index(f)
	if !l.both(a) || !l.both(b) || len(f.Rules) != 4 || len(f.ProfilesOff) != 0 || len(f.Notes) != 0 || f.Profiles != 1 {
		t.Fatalf("facts %+v", f)
	}
	wantCalls(t, r.calls, pfViewCalls...)

	// No anchor: no rules, and neither its rules nor its table is asked for.
	r = pfWorking()
	r.say(cmdPfAnchors, pfAnchorsWithout)
	f, err = pfFirewall{run: r.run, tokens: &memTokens{}}.look(ctx)
	if err != nil || len(f.Rules) != 0 || len(f.Notes) != 0 {
		t.Fatalf("no anchor: %+v %v", f, err)
	}
	wantCalls(t, r.calls, cmdPfInfo, cmdPfMain, cmdPfAnchors)

	// pf off: said, and the addresses are not blocked.
	r = pfWorking(pfShowOne)
	r.say(cmdPfInfo, pfInfoOff)
	f, _ = pfFirewall{run: r.run}.look(ctx)
	st := report(record{Blocks: []Entry{entry(a, t0, 0, "")}}, f)
	if st.Blocks[0].Confirmed || fmt.Sprint(st.ProfilesOff) != "[pf]" || !strings.Contains(notes(st), "the firewall is off for pf") {
		t.Fatalf("pf off: %+v", st)
	}
	// The main rules do not reach com.apple/*.
	r = pfWorking(pfShowOne)
	r.say(cmdPfMain, "")
	f, _ = pfFirewall{run: r.run}.look(ctx)
	if index(f).both(a) || !strings.Contains(strings.Join(f.Notes, "\n"), "never reached") {
		t.Fatalf("anchor not reached: %+v", f)
	}
	// The anchor's rules were changed: a pass before the blocks, or one block gone.
	for _, rules := range []string{"pass quick from <whitehat_contain> to any\n" + pfAnchorRules, pfRules[0] + "\n", ""} {
		r = pfWorking(pfShowOne)
		r.say(cmdPfRules, rules)
		f, _ = pfFirewall{run: r.run}.look(ctx)
		if !index(f).has("in", a) || index(f).both(a) || len(f.Notes) == 0 {
			t.Fatalf("changed anchor %q: %+v", rules, f)
		}
	}
	// Entries whitehat does not add are named for what they are.
	r = pfWorking("   198.51.100.0/24\n  !198.51.100.9\n   203.0.113.7\n")
	f, _ = pfFirewall{run: r.run}.look(ctx)
	st = report(record{Blocks: []Entry{entry(a, t0, 0, "")}}, f)
	if !st.Blocks[0].Confirmed || fmt.Sprint(st.Unrecorded) != "[table <whitehat_contain> entry !198.51.100.9 table <whitehat_contain> entry 198.51.100.0/24]" ||
		!strings.Contains(notes(st), `in whitehat's pf anchor "com.apple/000.whitehat-contain" that whitehat did not make`) {
		t.Fatalf("foreign entries: %+v", st)
	}
	// An answer that does not say whether pf is on is an error.
	r = pfWorking()
	r.say(cmdPfInfo, "pfctl: /dev/pf: Permission denied\n")
	if _, err := (pfFirewall{run: r.run}).look(ctx); err == nil {
		t.Fatal("an unreadable status passed")
	}
}

func TestPfAddAndRemove(t *testing.T) {
	a, b := ip("203.0.113.7"), ip("198.51.100.23")
	tokens := &memTokens{}

	// The first block: pf is off and the anchor is not there yet.
	r := pfWorking()
	r.say(cmdPfInfo, pfInfoOff)
	r.say(cmdPfAnchors, pfAnchorsWithout)
	p := pfFirewall{run: r.run, tokens: tokens}
	if err := p.add(ctx, a, ruleName("in", a), ruleName("out", a)); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, r.calls, cmdPfInfo, cmdPfMain, cmdPfAnchors,
		"/sbin/pfctl -a com.apple/000.whitehat-contain -f -",
		"/sbin/pfctl -a com.apple/000.whitehat-contain -t whitehat_contain -T add 203.0.113.7",
		cmdPfEnable)
	if r.stdins[3] != pfRuleset || len(r.stdins) != 1 {
		t.Fatalf("standard input %q", r.stdins)
	}
	if tokens.token != "10168248592620580443" || tokens.saved != 1 {
		t.Fatalf("token %+v", tokens)
	}

	// The next one: pf is on with whitehat's reference, the rules are loaded.
	r = pfWorking(pfShowOne)
	p.run = r.run
	if err := p.add(ctx, b, ruleName("in", b), ruleName("out", b)); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, r.calls, append(append([]string{}, pfViewCalls...), "/sbin/pfctl -a com.apple/000.whitehat-contain -t whitehat_contain -T add 198.51.100.23")...)

	// pf was turned off since: whitehat's token is dead, a new one is taken.
	r = pfWorking(pfShowBoth)
	r.say(cmdPfInfo, pfInfoOff)
	r.stderr[cmdPfEnable] = "pf enabled\nToken : 42\n"
	p.run = r.run
	if err := p.add(ctx, b, ruleName("in", b), ""); err != nil || r.calls[len(r.calls)-1] != cmdPfEnable || tokens.token != "42" {
		t.Fatalf("re-enable: %v %v %+v", err, r.calls, tokens)
	}

	// One of two goes: only its entry is deleted; pf and the anchor stay.
	r = pfWorking(pfShowBoth, "   198.51.100.23\n")
	p.run = r.run
	if err := p.remove(ctx, []string{ruleName("in", a), ruleName("out", a)}); err != nil {
		t.Fatal(err)
	}
	want := append(append([]string{}, pfViewCalls...), "/sbin/pfctl -a com.apple/000.whitehat-contain -t whitehat_contain -T delete 203.0.113.7")
	wantCalls(t, r.calls, append(want, pfViewCalls...)...)
	if tokens.dropped != 0 {
		t.Fatal("the token was given back while a block was left")
	}

	// The last one goes: the rules and the table go, and the reference is given back.
	r = pfWorking("   198.51.100.23\n", "")
	p.run = r.run
	if err := p.remove(ctx, []string{ruleName("in", b), ruleName("out", b)}); err != nil {
		t.Fatal(err)
	}
	want = append(append([]string{}, pfViewCalls...), "/sbin/pfctl -a com.apple/000.whitehat-contain -t whitehat_contain -T delete 198.51.100.23")
	want = append(want, pfViewCalls...)
	wantCalls(t, r.calls, append(want,
		"/sbin/pfctl -a com.apple/000.whitehat-contain -F rules",
		"/sbin/pfctl -a com.apple/000.whitehat-contain -t whitehat_contain -T kill",
		"/sbin/pfctl -X 42")...)
	if tokens.token != "" || tokens.dropped != 1 {
		t.Fatalf("token after the last undo: %+v", tokens)
	}

	// With no token kept (another program turned pf on first), none is given back.
	r = pfWorking(pfShowOne, "")
	p.run = r.run
	if err := p.remove(ctx, []string{ruleName("in", a)}); err != nil || strings.Contains(strings.Join(r.calls, "\n"), "-X") {
		t.Fatalf("release without a token: %v %v", err, r.calls)
	}
}

// ---- what every firewall refuses ----

func TestUnixRefusals(t *testing.T) {
	a := ip("203.0.113.7")
	for name, mk := range map[string]func(runFunc) firewall{
		"nft":      func(r runFunc) firewall { return nftFirewall{bin: nftBin, run: r} },
		"iptables": func(r runFunc) firewall { return iptFirewall{bin: iptBin, run: r} },
		"pf":       func(r runFunc) firewall { return pfFirewall{run: r, tokens: &memTokens{}} },
	} {
		r := newFakeRun()
		fw := mk(r.run)
		for _, c := range []struct {
			addr    netip.Addr
			in, out string
		}{
			{ip("2001:db8::7"), "whitehat-contain-in-0-0-0-7", ""},
			{ip("::ffff:203.0.113.7"), ruleName("in", a), ruleName("out", a)},
			{netip.Addr{}, "", ""},
			{a, ruleName("in", ip("203.0.113.8")), ""},
			{a, ruleName("out", a), ruleName("in", a)},
			{a, "CoreNet-DHCP-In", ""},
		} {
			if err := fw.add(ctx, c.addr, c.in, c.out); err == nil {
				t.Errorf("%s: add %v %q %q was not refused", name, c.addr, c.in, c.out)
			}
			if err := unixOn(fw).Add(ctx, c.addr, c.in, c.out); err == nil {
				t.Errorf("%s: Add %v %q %q was not refused", name, c.addr, c.in, c.out)
			}
		}
		for _, names := range [][]string{
			{"CoreNet-DHCP-In"},
			{ruleName("in", a), "CoreNet-DHCP-In"},
			{"whitehat-contain-in-010-0-0-1"},
			{"whitehat-contain-in-203-0-113-7; flush ruleset"},
			{"*"},
		} {
			if err := fw.remove(ctx, names); err == nil {
				t.Errorf("%s: remove %q was not refused", name, names)
			}
			if err := unixOn(fw).Remove(ctx, names); err == nil {
				t.Errorf("%s: Remove %q was not refused", name, names)
			}
		}
		if len(r.calls) != 0 {
			t.Errorf("%s: a refused call still ran %v", name, r.calls)
		}
		// Without root nothing is started.
		u := unixOn(fw)
		u.root = func() bool { return false }
		if _, err := u.Look(ctx); !errors.Is(err, errNotRoot) {
			t.Errorf("%s: look without root: %v", name, err)
		}
		if err := u.Add(ctx, a, ruleName("in", a), ruleName("out", a)); !errors.Is(err, errNotRoot) {
			t.Errorf("%s: add without root: %v", name, err)
		}
		if err := u.Remove(ctx, []string{ruleName("in", a)}); !errors.Is(err, errNotRoot) {
			t.Errorf("%s: remove without root: %v", name, err)
		}
		if len(r.calls) != 0 {
			t.Errorf("%s: without root it still ran %v", name, r.calls)
		}
	}
}

// ---- default gateways ----

func TestRoutes(t *testing.T) {
	proc := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT                                                       \n" +
		"eth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0                                                                               \n" +
		"eth0\t000200C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0                                                                               \n" +
		"wlan0\t00000000\t016433C6\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" + // 198.51.100.1
		"eth1\t00000000\t017100CB\t0002\t0\t0\t700\t00000000\t0\t0\t0\n" + // 203.0.113.1, down: left out
		"eth0\t00000000\t010200C0\t0003\t0\t0\t200\t00000000\t0\t0\t0\n" + // the same gateway again
		"docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
	gw, err := parseProcRoute(proc, binary.LittleEndian)
	if err != nil || fmt.Sprint(gw) != "[192.0.2.1 198.51.100.1]" {
		t.Fatalf("%v %v", gw, err)
	}
	if gw, err := parseProcRoute(strings.Replace(proc, "010200C0", "C0000201", 1), binary.BigEndian); err != nil || gw[0] != ip("192.0.2.1") {
		t.Fatalf("big-endian: %v %v", gw, err)
	}
	if _, err := parseProcRoute("", binary.LittleEndian); err == nil {
		t.Error("an empty routing table passed")
	}
	if _, err := parseProcRoute(strings.Replace(proc, "010200C0", "zz", 1), binary.LittleEndian); err == nil {
		t.Error("a gateway that is not a number passed")
	}

	netstat := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.0.2.1          UGScg                 en0
default            link#18            UCSIg             utun3
127                127.0.0.1          UCS                   lo0
127.0.0.1          127.0.0.1          UH                    lo0
192.0.2            link#6             UCS                   en0      !
192.0.2.1/32       link#6             UCS                   en0      !
`
	gw, err = parseNetstatGateways(netstat)
	if err != nil || fmt.Sprint(gw) != "[192.0.2.1]" {
		t.Fatalf("%v %v", gw, err)
	}
	if _, err := parseNetstatGateways("netstat: sysctl: Operation not permitted\n"); err == nil {
		t.Error("an answer without its header passed")
	}
}

// ---- the shape of every command ----

// The commands are fixed programs at fixed paths, with one value per
// argument and nothing a shell or nft could read as more.
func TestUnixCommandShapes(t *testing.T) {
	a := ip("203.0.113.7")
	all := newFakeRun()
	all.say(cmdNftTables, nftTablesWith)
	all.say(cmdNftTable, nftTableJSON(nftRuleIn, nftRuleOut))
	all.say(cmdIptS, iptListing)
	for k, v := range pfWorking(pfShowOne).answers {
		all.answers[k] = v
	}
	all.stderr[cmdPfEnable] = pfEnableErr
	for _, fw := range []firewall{nftFirewall{bin: nftBin, run: all.run}, iptFirewall{bin: iptBin, run: all.run}, pfFirewall{run: all.run, tokens: &memTokens{token: "42"}}} {
		fw.look(ctx)
		fw.add(ctx, a, ruleName("in", a), ruleName("out", a))
		fw.remove(ctx, []string{ruleName("in", a), ruleName("out", a)})
	}
	allowed := map[string]bool{"/usr/sbin/nft": true, "/sbin/nft": true, "/usr/sbin/iptables": true, "/sbin/iptables": true, "/sbin/pfctl": true}
	for _, p := range append(append([]string{}, nftPaths...), iptPaths...) {
		if !allowed[p] {
			t.Errorf("a program outside the fixed paths: %s", p)
		}
	}
	unsafe := regexp.MustCompile(`[\s;|&$` + "`" + `<>(){}'\\*?\[\]#]`)
	quotedName := regexp.MustCompile(`^"whitehat-contain-(in|out)-[0-9]{1,3}-[0-9]{1,3}-[0-9]{1,3}-[0-9]{1,3}"$`)
	for _, argv := range all.argvs {
		if !allowed[argv[0]] {
			t.Errorf("ran %q, which is not one of the fixed programs", argv[0])
		}
		for _, w := range argv[1:] {
			if w == "" || unsafe.MatchString(w) || (strings.Contains(w, `"`) && !quotedName.MatchString(w)) {
				t.Errorf("%q has the argument %q", joined(argv), w)
			}
		}
	}
	if len(all.argvs) < 30 {
		t.Fatalf("only %d commands were seen", len(all.argvs))
	}

	// The source: one place starts a program, and it is no shell.
	run, err := os.ReadFile("run_unix.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(run), "exec.Command") != 1 || regexp.MustCompile(`"(/bin/)?(ba|z|da)?sh"|"-c"`).Match(run) {
		t.Error("run_unix.go must start programs in exactly one place, and never a shell")
	}
	for _, name := range []string{"unix.go", "unix_nft.go", "unix_ipt.go", "unix_pf.go", "contain_linux.go", "contain_darwin.go"} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), `"os/exec"`) || strings.Contains(string(src), "exec.Command") {
			t.Errorf("%s must not start programs itself; execRun does", name)
		}
		if m := regexp.MustCompile(`(?i)\bkill\(|Process\.Kill|syscall\.Kill|pkill|killall`).Find(src); m != nil {
			t.Errorf("%s must not end processes: found %q", name, m)
		}
	}
}

// memFirewall is a firewall that holds its rules in memory.
type memFirewall struct {
	group string
	rules map[string]Rule
	fail  bool // look fails, as a firewall that cannot be read
}

func (m *memFirewall) look(context.Context) (Facts, error) {
	if m.fail {
		return Facts{}, errors.New("cannot be read")
	}
	f := Facts{Profiles: 1, Group: m.group}
	for _, r := range m.rules {
		f.Rules = append(f.Rules, r)
	}
	return f, nil
}

func (m *memFirewall) add(_ context.Context, a netip.Addr, in, out string) error {
	m.rules[in] = Rule{Name: in, Enabled: true, Action: "Block", Direction: "Inbound", Remote: a.String()}
	m.rules[out] = Rule{Name: out, Enabled: true, Action: "Block", Direction: "Outbound", Remote: a.String()}
	return nil
}

func (m *memFirewall) remove(_ context.Context, names []string) error {
	if m.fail {
		return errors.New("cannot be changed")
	}
	for _, n := range names {
		delete(m.rules, n)
	}
	return nil
}

// A block made with iptables before nft was installed is still seen, and its
// undo takes it away there; a firewall that cannot be read is left alone.
func TestBlockMadeWithAnotherFirewall(t *testing.T) {
	a := ip("198.51.100.7")
	in, out := ruleName("in", a), ruleName("out", a)
	ipt := &memFirewall{group: "whitehat's iptables chain", rules: map[string]Rule{}}
	ipt.add(context.Background(), a, in, out)
	nft := &memFirewall{group: "whitehat's nftables table", rules: map[string]Rule{}}
	broken := &memFirewall{group: "pf", rules: map[string]Rule{}, fail: true}
	u := unixOn(nft)
	u.others = []firewall{broken, ipt}
	f, err := u.Look(context.Background())
	if err != nil || len(f.Rules) != 2 || len(f.Notes) != 1 || !strings.Contains(f.Notes[0], "whitehat's iptables chain") {
		t.Fatalf("look: %v %+v", err, f)
	}
	if err := u.Remove(context.Background(), []string{in, out}); err != nil || len(ipt.rules) != 0 {
		t.Fatalf("remove: %v, left %v", err, ipt.rules)
	}
	if f, _ := u.Look(context.Background()); len(f.Rules) != 0 || len(f.Notes) != 0 {
		t.Errorf("after: %+v", f)
	}
}
