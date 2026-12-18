package contain

// Blocking with iptables, on Linux where nft is not installed. Tested against
// recorded output of iptables, and tried once on a real firewall: iptables
// 1.8.11 (nf_tables) on Ubuntu 26.04 under WSL 2 (real_linux_test.go).
// iptables-legacy is untried.
//
// whitehat keeps its rules in a chain of its own, WHITEHAT-CONTAIN, which
// INPUT and OUTPUT of the filter table jump to first (inserted at the top,
// once). Each blocked address has two rules there:
//
//	-s <address> -m comment --comment whitehat-contain-in-<a>-<b>-<c>-<d> -j DROP
//	-d <address> -m comment --comment whitehat-contain-out-<a>-<b>-<c>-<d> -j DROP
//
// A rule is removed with -D and the exact rule, built again from its name.
// The chain and its two jumps are removed when its last rule is.

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
)

const iptChain = "WHITEHAT-CONTAIN"

// iptPaths are where iptables is looked for, in this order. PATH is not
// searched.
var iptPaths = []string{"/usr/sbin/iptables", "/sbin/iptables"}

// iptHooks is the built-in chain that jumps to whitehat's chain for each
// direction, with the option that names the remote address.
var iptHooks = map[string]struct{ hook, opt, direction string }{
	"in":  {"INPUT", "-s", "Inbound"},
	"out": {"OUTPUT", "-d", "Outbound"},
}

type iptFirewall struct {
	bin string // one of iptPaths
	run runFunc
}

// Every command waits for the xtables lock (-w) instead of failing at once
// when another program holds it.

// argvList prints every rule of the filter table, whitehat's chain and the
// jumps to it among them. A chain that is not there is simply not printed.
func (t iptFirewall) argvList() []string     { return []string{t.bin, "-w", "-S"} }
func (t iptFirewall) argvNewChain() []string { return []string{t.bin, "-w", "-N", iptChain} }
func (t iptFirewall) argvDropChain() []string {
	return []string{t.bin, "-w", "-X", iptChain}
}

// argvJump checks (-C), inserts at the top (-I) or deletes (-D) the jump
// from a built-in chain to whitehat's.
func (t iptFirewall) argvJump(op, hook string) []string {
	return []string{t.bin, "-w", op, hook, "-j", iptChain}
}

// argvRule checks (-C), appends (-A) or deletes (-D) the exact rule of one
// direction for one address.
func (t iptFirewall) argvRule(op, dir string, a netip.Addr) []string {
	return []string{t.bin, "-w", op, iptChain, iptHooks[dir].opt, a.String(), "-m", "comment", "--comment", ruleName(dir, a), "-j", "DROP"}
}

// iptView is what "iptables -S" shows of whitehat's chain.
type iptView struct {
	chain bool           // the chain is there
	jumps map[string]int // "INPUT"/"OUTPUT": how many plain jumps to the chain it has
	rules [][]string     // the words of each rule of the chain, after "-A WHITEHAT-CONTAIN"
}

func parseIptables(out string) iptView {
	v := iptView{jumps: map[string]int{}}
	for _, line := range strings.Split(out, "\n") {
		w := splitIptables(strings.TrimSpace(line))
		switch {
		case len(w) == 2 && w[0] == "-N" && w[1] == iptChain:
			v.chain = true
		case len(w) >= 2 && w[0] == "-A" && w[1] == iptChain:
			v.rules = append(v.rules, w[2:])
		case len(w) == 4 && w[0] == "-A" && w[2] == "-j" && w[3] == iptChain:
			v.jumps[w[1]]++
		}
	}
	return v
}

// splitIptables splits one line of "iptables -S" into its words. A word in
// double quotes may hold spaces, and \" or \\ inside it.
func splitIptables(line string) []string {
	var words []string
	var b strings.Builder
	in, quoted, escaped := false, false, false
	for _, r := range line {
		switch {
		case escaped:
			b.WriteRune(r)
			escaped = false
		case quoted && r == '\\':
			escaped = true
		case r == '"':
			quoted, in = !quoted, true
		case !quoted && (r == ' ' || r == '\t'):
			if in {
				words = append(words, b.String())
				b.Reset()
				in = false
			}
		default:
			b.WriteRune(r)
			in = true
		}
	}
	if in {
		words = append(words, b.String())
	}
	return words
}

// rule reads one rule of whitehat's chain. It counts as whitehat's block only
// when it is exactly the rule argvRule appends, and it is enabled only when
// its built-in chain jumps to whitehat's.
func (v iptView) rule(w []string) Rule {
	r := Rule{Name: "iptables rule: " + strings.Join(w, " ")}
	for i := 0; i+1 < len(w); i++ {
		if w[i] == "--comment" && w[i+1] != "" {
			r.Name = w[i+1]
		}
	}
	dir := ""
	if len(w) >= 2 {
		switch w[0] {
		case "-s":
			dir = "in"
		case "-d":
			dir = "out"
		}
	}
	if dir == "" {
		return r
	}
	h := iptHooks[dir]
	r.Direction, r.Remote, r.Enabled = h.direction, w[1], v.jumps[h.hook] > 0
	if len(w) == 8 && w[2] == "-m" && w[3] == "comment" && w[4] == "--comment" && w[6] == "-j" && w[7] == "DROP" {
		r.Action = "Block"
	}
	return r
}

func (v iptView) facts() Facts {
	f := Facts{Profiles: 1, Group: fmt.Sprintf("whitehat's iptables chain %q", iptChain)}
	if !v.chain {
		return f
	}
	for _, dir := range []string{"in", "out"} {
		if h := iptHooks[dir]; v.jumps[h.hook] == 0 {
			f.Notes = append(f.Notes, fmt.Sprintf("the chain %s does not jump to whitehat's chain %s, so whitehat's %s blocks are never reached", h.hook, iptChain, strings.ToLower(h.direction)))
		}
	}
	for _, w := range v.rules {
		f.Rules = append(f.Rules, v.rule(w))
	}
	return f
}

func (t iptFirewall) view(ctx context.Context) (iptView, error) {
	out, _, err := t.run(ctx, "", t.argvList()...)
	if err != nil {
		return iptView{}, err
	}
	return parseIptables(out), nil
}

func (t iptFirewall) look(ctx context.Context) (Facts, error) {
	v, err := t.view(ctx)
	if err != nil {
		return Facts{}, err
	}
	return v.facts(), nil
}

func (t iptFirewall) add(ctx context.Context, a netip.Addr, in, out string) error {
	if err := checkAdd(a, in, out); err != nil || (in == "" && out == "") {
		return err
	}
	v, err := t.view(ctx)
	if err != nil {
		return err
	}
	if !v.chain {
		if _, _, err := t.run(ctx, "", t.argvNewChain()...); err != nil {
			return fmt.Errorf("could not make whitehat's iptables chain: %w", err)
		}
	}
	for _, d := range []struct{ dir, name string }{{"in", in}, {"out", out}} {
		if d.name == "" {
			continue
		}
		// -C fails when the jump or the rule is not there: then it is made.
		// When -C fails for another reason, so does what follows, and that
		// error is the one reported.
		hook := iptHooks[d.dir].hook
		if _, _, err := t.run(ctx, "", t.argvJump("-C", hook)...); err != nil {
			if _, _, err := t.run(ctx, "", t.argvJump("-I", hook)...); err != nil {
				return fmt.Errorf("could not send %s through whitehat's iptables chain: %w", hook, err)
			}
		}
		if _, _, err := t.run(ctx, "", t.argvRule("-C", d.dir, a)...); err != nil {
			if _, _, err := t.run(ctx, "", t.argvRule("-A", d.dir, a)...); err != nil {
				return fmt.Errorf("could not add the rule %s: %w", d.name, err)
			}
		}
	}
	return nil
}

// remove deletes each named rule with -D and the exact rule built again from
// its name. A rule that was changed in place does not match, stays, and is
// reported by the caller as still there.
func (t iptFirewall) remove(ctx context.Context, names []string) error {
	if err := checkNames(names); err != nil {
		return err
	}
	v, err := t.view(ctx)
	if err != nil || !v.chain {
		return err
	}
	there := map[string]bool{}
	for _, w := range v.rules {
		there[v.rule(w).Name] = true
	}
	for _, n := range names {
		dir, a, _ := nameAddr(n)
		if !there[n] {
			continue
		}
		if _, _, err := t.run(ctx, "", t.argvRule("-D", dir, a)...); err != nil {
			return fmt.Errorf("could not remove the rule %s: %w", n, err)
		}
	}
	// Tidying up: an empty chain blocks nothing, so a failure here is not
	// one of the block, and is not reported.
	if v, err := t.view(ctx); err == nil && v.chain && len(v.rules) == 0 {
		for _, hook := range []string{"INPUT", "OUTPUT"} {
			for i := 0; i < v.jumps[hook]; i++ {
				t.run(ctx, "", t.argvJump("-D", hook)...)
			}
		}
		t.run(ctx, "", t.argvDropChain()...)
	}
	return nil
}
