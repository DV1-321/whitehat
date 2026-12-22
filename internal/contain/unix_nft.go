package contain

// Blocking with nftables, on Linux. Tested against recorded output of nft,
// and tried once on a real firewall: nft 1.1.6 on Ubuntu 26.04 under WSL 2
// (real_linux_test.go). Other versions are untried.
//
// whitehat keeps its rules in a table of its own, "inet whitehat_contain",
// with two base chains, input and output, hooked in at priority -10 with
// policy accept. Each blocked address has one rule per direction:
//
//	ip saddr <address> drop comment "whitehat-contain-in-<a>-<b>-<c>-<d>"   (chain input)
//	ip daddr <address> drop comment "whitehat-contain-out-<a>-<b>-<c>-<d>"  (chain output)
//
// A drop in any base chain is final in nftables, whatever other tables
// accept, so no other table can let the address through. The table is
// removed when its last rule is.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"whitehat/internal/wording"
)

const (
	nftFamily = "inet"
	nftTable  = "whitehat_contain"
)

// nftPaths are where nft is looked for, in this order. PATH is not searched.
var nftPaths = []string{"/usr/sbin/nft", "/sbin/nft"}

// nftSetup makes whitehat's table and its two base chains, or leaves them as
// they are when they are there already. It is fixed text: no value is ever
// written into it, and it reaches nft on its standard input ("nft -f -").
const nftSetup = `table inet whitehat_contain {
	chain input {
		type filter hook input priority -10; policy accept;
	}
	chain output {
		type filter hook output priority -10; policy accept;
	}
}
`

// nftChains is the two chains whitehat puts rules in, with the direction and
// the address field each one matches.
var nftChains = map[string]struct{ dir, direction, field string }{
	"input":  {"in", "Inbound", "saddr"},
	"output": {"out", "Outbound", "daddr"},
}

type nftFirewall struct {
	bin string // one of nftPaths
	run runFunc
}

func (n nftFirewall) argvListTables() []string { return []string{n.bin, "-j", "list", "tables"} }
func (n nftFirewall) argvListTable() []string {
	return []string{n.bin, "-j", "list", "table", nftFamily, nftTable}
}
func (n nftFirewall) argvSetup() []string { return []string{n.bin, "-f", "-"} }
func (n nftFirewall) argvDeleteTable() []string {
	return []string{n.bin, "delete", "table", nftFamily, nftTable}
}

// argvAdd is the rule for one direction. nft joins its arguments with spaces
// and reads them as its own language, so each value is one that cannot
// carry anything else: the address as netip prints an IPv4 address (digits
// and dots), the name as ruleName builds it (letters, digits and hyphens),
// in quotes.
func (n nftFirewall) argvAdd(dir string, a netip.Addr) []string {
	chain, field := "input", "saddr"
	if dir == "out" {
		chain, field = "output", "daddr"
	}
	return []string{n.bin, "add", "rule", nftFamily, nftTable, chain, "ip", field, a.String(), "drop", "comment", `"` + ruleName(dir, a) + `"`}
}

// argvDelete removes one rule by its handle. chain is only ever "input" or
// "output", and the handle a number.
func (n nftFirewall) argvDelete(chain string, handle uint64) []string {
	return []string{n.bin, "delete", "rule", nftFamily, nftTable, chain, "handle", strconv.FormatUint(handle, 10)}
}

// The JSON nft prints ("nft -j"). Objects of other kinds (metainfo, sets,
// maps) leave all three fields empty and are passed over.
type nftDoc struct {
	Nftables *[]nftObj `json:"nftables"`
}

type nftObj struct {
	Table *nftTableObj `json:"table"`
	Chain *nftChain    `json:"chain"`
	Rule  *nftRule     `json:"rule"`
}

type nftTableObj struct {
	Family string `json:"family"`
	Name   string `json:"name"`
}

type nftChain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Hook   string `json:"hook"`
	Policy string `json:"policy"`
}

type nftRule struct {
	Family  string            `json:"family"`
	Table   string            `json:"table"`
	Chain   string            `json:"chain"`
	Handle  uint64            `json:"handle"`
	Comment string            `json:"comment"`
	Expr    []json.RawMessage `json:"expr"`
}

type nftMatch struct {
	Op   string `json:"op"`
	Left struct {
		Payload *struct {
			Protocol string `json:"protocol"`
			Field    string `json:"field"`
		} `json:"payload"`
	} `json:"left"`
	Right json.RawMessage `json:"right"`
}

func parseNftDoc(out string) ([]nftObj, error) {
	var d nftDoc
	if err := json.Unmarshal([]byte(out), &d); err != nil || d.Nftables == nil {
		return nil, fmt.Errorf("the answer of nft could not be read: %s", clip(out))
	}
	return *d.Nftables, nil
}

// parseNftTables says whether "nft -j list tables" names whitehat's table.
func parseNftTables(out string) (bool, error) {
	objs, err := parseNftDoc(out)
	if err != nil {
		return false, err
	}
	for _, o := range objs {
		if o.Table != nil && o.Table.Family == nftFamily && o.Table.Name == nftTable {
			return true, nil
		}
	}
	return false, nil
}

// nftView is whitehat's table as "nft -j list table inet whitehat_contain"
// shows it.
type nftView struct {
	chains map[string]nftChain
	rules  []nftRule
}

func parseNftTable(out string) (nftView, error) {
	objs, err := parseNftDoc(out)
	if err != nil {
		return nftView{}, err
	}
	v := nftView{chains: map[string]nftChain{}}
	for _, o := range objs {
		switch {
		case o.Chain != nil && o.Chain.Family == nftFamily && o.Chain.Table == nftTable:
			v.chains[o.Chain.Name] = *o.Chain
		case o.Rule != nil && o.Rule.Family == nftFamily && o.Rule.Table == nftTable:
			v.rules = append(v.rules, *o.Rule)
		}
	}
	return v, nil
}

// hooked says the chain is a base chain on its own hook, so its rules are
// reached.
func (v nftView) hooked(chain string) bool {
	c, ok := v.chains[chain]
	return ok && c.Type == "filter" && c.Hook == chain
}

// facts turns the table into rules as contain.go reads them, and says what
// keeps rules from being reached.
func (v nftView) facts() Facts {
	f := Facts{Profiles: 1, Group: fmt.Sprintf("whitehat's nftables table %q", nftFamily+" "+nftTable)}
	for _, chain := range []string{"input", "output"} {
		if !v.hooked(chain) {
			f.Notes = append(f.Notes, fmt.Sprintf("whitehat's nftables table has no working chain %q (a filter chain on the hook %s), so its rules there are never reached", chain, chain))
		} else if v.chains[chain].Policy == "drop" {
			f.Notes = append(f.Notes, fmt.Sprintf("the chain %q of whitehat's nftables table drops everything it does not let through (policy drop); whitehat makes it with policy accept, so it was changed", chain))
		}
	}
	for _, r := range v.rules {
		f.Rules = append(f.Rules, v.rule(r))
	}
	return f
}

// rule reads one rule. It counts as whitehat's block only when it is exactly
// "ip saddr <address> drop" in input or "ip daddr <address> drop" in output.
func (v nftView) rule(r nftRule) Rule {
	out := Rule{Name: r.Comment, Direction: r.Chain}
	if out.Name == "" {
		out.Name = fmt.Sprintf("nft rule handle %d in chain %s", r.Handle, r.Chain)
	}
	want, ours := nftChains[r.Chain]
	if ours {
		out.Direction = want.direction
	}
	out.Enabled = ours && v.hooked(r.Chain)
	remote, field, exact := nftMatchDrop(r.Expr)
	out.Remote = remote
	if ours && exact && field == want.field {
		out.Action = "Block"
	}
	return out
}

// nftMatchDrop reads the expressions of a rule. exact is true only for one
// match "ip <field> == <address>" followed by drop, and nothing else.
func nftMatchDrop(expr []json.RawMessage) (remote, field string, exact bool) {
	parts := make([]map[string]json.RawMessage, 0, len(expr))
	for _, e := range expr {
		var m map[string]json.RawMessage
		if json.Unmarshal(e, &m) != nil || len(m) != 1 {
			return "", "", false
		}
		parts = append(parts, m)
	}
	if len(parts) == 0 {
		return "", "", false
	}
	// The first "ip ..." match gives the address, so that a rule that was
	// changed can still be told by the address it is about.
	op, first := "", false
	for i, p := range parts {
		if m, ok := nftIPMatch(p); ok {
			json.Unmarshal(m.Right, &remote) // left "" when it is not one address
			field, op, first = m.Left.Payload.Field, m.Op, i == 0
			break
		}
	}
	_, drop := parts[len(parts)-1]["drop"]
	exact = len(parts) == 2 && first && drop && op == "==" && remote != "" && (field == "saddr" || field == "daddr")
	return remote, field, exact
}

// nftIPMatch reads one expression as a match on an "ip" header field.
func nftIPMatch(p map[string]json.RawMessage) (nftMatch, bool) {
	var m nftMatch
	raw, ok := p["match"]
	if !ok || json.Unmarshal(raw, &m) != nil || m.Left.Payload == nil || m.Left.Payload.Protocol != "ip" {
		return nftMatch{}, false
	}
	return m, true
}

func (n nftFirewall) present(ctx context.Context) (bool, error) {
	out, _, err := n.run(ctx, "", n.argvListTables()...)
	if err != nil {
		return false, err
	}
	return parseNftTables(out)
}

// view lists whitehat's table. A table that is not there is an empty view,
// with there false: no rules, nothing blocked.
func (n nftFirewall) view(ctx context.Context) (v nftView, there bool, err error) {
	if there, err = n.present(ctx); err != nil || !there {
		return nftView{chains: map[string]nftChain{}}, false, err
	}
	out, _, err := n.run(ctx, "", n.argvListTable()...)
	if err != nil {
		return nftView{}, true, err
	}
	v, err = parseNftTable(out)
	return v, true, err
}

func (n nftFirewall) look(ctx context.Context) (Facts, error) {
	v, there, err := n.view(ctx)
	if err != nil {
		return Facts{}, err
	}
	if !there {
		return Facts{Profiles: 1, Group: fmt.Sprintf("whitehat's nftables table %q", nftFamily+" "+nftTable)}, nil
	}
	return v.facts(), nil
}

func (n nftFirewall) add(ctx context.Context, a netip.Addr, in, out string) error {
	if err := checkAdd(a, in, out); err != nil || (in == "" && out == "") {
		return err
	}
	if _, _, err := n.run(ctx, nftSetup, n.argvSetup()...); err != nil {
		return fmt.Errorf("could not make whitehat's nftables table: %w", err)
	}
	for _, d := range []struct{ dir, name string }{{"in", in}, {"out", out}} {
		if d.name == "" {
			continue
		}
		if _, _, err := n.run(ctx, "", n.argvAdd(d.dir, a)...); err != nil {
			return fmt.Errorf("could not add the rule %s: %w", d.name, err)
		}
	}
	return nil
}

// remove deletes, by handle, every rule of whitehat's table whose comment is
// one of names, then the table when nothing is left in it.
func (n nftFirewall) remove(ctx context.Context, names []string) error {
	if err := checkNames(names); err != nil {
		return err
	}
	want := map[string]bool{}
	for _, name := range names {
		want[name] = true
	}
	v, there, err := n.view(ctx)
	if err != nil || !there {
		return err
	}
	for _, r := range v.rules {
		if _, ours := nftChains[r.Chain]; !ours || !want[r.Comment] || r.Handle == 0 {
			continue
		}
		if _, _, err := n.run(ctx, "", n.argvDelete(r.Chain, r.Handle)...); err != nil {
			return fmt.Errorf("could not remove the rule %s: %w", r.Comment, err)
		}
	}
	// Tidying up: an empty table blocks nothing, so a failure here is not
	// one of the block, and is not reported.
	if v, there, err := n.view(ctx); err == nil && there && len(v.rules) == 0 {
		n.run(ctx, "", n.argvDeleteTable()...)
	}
	return nil
}

// clip shortens what a program printed, for an error message.
func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		return wording.Cut(s, 300)
	}
	return s
}
