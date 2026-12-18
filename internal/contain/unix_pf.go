package contain

// Blocking with pf, on macOS. Untried on a real Mac: tested only against
// recorded output of pfctl. real_darwin_test.go is the trial to run on one.
//
// whitehat loads two rules into an anchor of its own,
// com.apple/000.whitehat-contain, which the default /etc/pf.conf reaches
// through its line anchor "com.apple/*". pf goes through the anchors under
// it in the order of their names; "000." puts whitehat's before Apple's
// (200.AirDrop, 250.ApplicationFirewall), so that a "pass quick" of theirs
// cannot come first:
//
//	table <whitehat_contain> persist
//	block drop quick from <whitehat_contain> to any
//	block drop quick from any to <whitehat_contain>
//
// A blocked address is an entry of that table: one entry blocks both
// directions. A pf table entry has no name, so Look reports both rules,
// whitehat-contain-in-... and whitehat-contain-out-..., for each address in
// the table, and counts them as blocks only while the two rules are loaded,
// pf is on and its main rules reach the anchor.
//
// macOS keeps pf off unless something turns it on. A block turns it on with
// "pfctl -E", which takes a reference and prints a token for it; the last
// undo gives the reference back with "pfctl -X <token>", so pf is left on
// only if something else keeps it on. Where the token is kept: see
// tokenStore.
//
// The table is declared without addresses, so loading the two rules again
// does not empty it: pf replaces a table's addresses on load only when the
// ruleset lists some.

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	pfctlPath   = "/sbin/pfctl"
	pfAnchor    = "com.apple/000.whitehat-contain"
	pfTable     = "whitehat_contain"
	pfAppleStar = `anchor "com.apple/*"` // how pfctl prints the line of /etc/pf.conf that reaches the anchor
)

// pfRuleset is everything whitehat loads into its anchor, on pfctl's standard
// input ("pfctl -a ... -f -"). It is fixed text: no value is ever written
// into it. The addresses go into the table, one argument each.
const pfRuleset = "table <whitehat_contain> persist\n" +
	"block drop quick from <whitehat_contain> to any\n" +
	"block drop quick from any to <whitehat_contain>\n"

// pfRules is how "pfctl -a com.apple/000.whitehat-contain -s rules" prints the two
// rules back, in order.
var pfRules = []string{
	"block drop quick from <whitehat_contain> to any",
	"block drop quick from any to <whitehat_contain>",
}

// tokenStore keeps the token of the reference "pfctl -E" took, so that the
// last undo can give that reference back and no other.
//
// The real one (contain_darwin.go) keeps it in a file of whitehat's
// machine-wide folder that only root can change (internal/admindir), not in
// the environment folder: pf and its anchor are one per computer, whichever
// folder a block was made from, and a token that a person without root could
// write there would let them make whitehat, as root, give back a reference
// of another program's and so turn pf off under it. A file that is not
// root's alone, or that holds anything but a number, is not believed.
type tokenStore interface {
	load() (token string, ok bool)
	save(token string) error
	drop()
}

var pfTokenRe = regexp.MustCompile(`(?m)^\s*Token\s*:\s*([0-9]{1,20})\s*$`)

// validToken is a token as pfctl prints it: a 64-bit number in decimal.
func validToken(s string) bool {
	if s == "" || len(s) > 20 || strings.Trim(s, "0123456789") != "" {
		return false
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

// parsePfToken finds the token in what "pfctl -E" printed.
func parsePfToken(out string) (string, bool) {
	m := pfTokenRe.FindStringSubmatch(out)
	if m == nil || !validToken(m[1]) {
		return "", false
	}
	return m[1], true
}

type pfFirewall struct {
	run    runFunc
	tokens tokenStore
}

func pfArgv(args ...string) []string { return append([]string{pfctlPath}, args...) }

func (pfFirewall) argvInfo() []string    { return pfArgv("-s", "info") }
func (pfFirewall) argvMain() []string    { return pfArgv("-s", "rules") }
func (pfFirewall) argvAnchors() []string { return pfArgv("-v", "-s", "Anchors") }
func (pfFirewall) argvRules() []string   { return pfArgv("-a", pfAnchor, "-s", "rules") }
func (pfFirewall) argvTables() []string  { return pfArgv("-a", pfAnchor, "-s", "Tables") }
func (pfFirewall) argvShow() []string    { return pfArgv("-a", pfAnchor, "-t", pfTable, "-T", "show") }
func (pfFirewall) argvLoad() []string    { return pfArgv("-a", pfAnchor, "-f", "-") }
func (pfFirewall) argvFlush() []string   { return pfArgv("-a", pfAnchor, "-F", "rules") }
func (pfFirewall) argvKill() []string    { return pfArgv("-a", pfAnchor, "-t", pfTable, "-T", "kill") }
func (pfFirewall) argvEnable() []string  { return pfArgv("-E") }

func (pfFirewall) argvRelease(token string) []string { return pfArgv("-X", token) }

// argvTable adds or deletes addresses, one argument each.
func (pfFirewall) argvTable(op string, addrs ...netip.Addr) []string {
	argv := pfArgv("-a", pfAnchor, "-t", pfTable, "-T", op)
	for _, a := range addrs {
		argv = append(argv, a.String())
	}
	return argv
}

// pfView is what pfctl shows of pf and of whitehat's anchor.
type pfView struct {
	enabled   bool     // pf is on
	evaluated bool     // the main rules reach anchor "com.apple/*"
	anchor    bool     // whitehat's anchor is there
	loaded    bool     // it holds exactly whitehat's two rules
	other     []string // rule lines in it that are not whitehat's
	table     bool     // its table is there
	entries   []string // the table's entries as pfctl prints them
}

// lines is the lines of a program's output, trimmed, without empty ones.
func lines(out string) []string {
	var l []string
	for _, s := range strings.Split(out, "\n") {
		if s = strings.TrimSpace(s); s != "" {
			l = append(l, s)
		}
	}
	return l
}

// parsePfStatus reads "pfctl -s info": is pf on?
func parsePfStatus(out string) (bool, error) {
	for _, l := range lines(out) {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "Status:" {
			switch f[1] {
			case "Enabled":
				return true, nil
			case "Disabled":
				return false, nil
			}
		}
	}
	return false, fmt.Errorf("pfctl did not say whether pf is on: %s", clip(out))
}

// parsePfMain says whether the main rules ("pfctl -s rules") reach the
// anchors under com.apple.
func parsePfMain(out string) bool {
	for _, l := range lines(out) {
		if l == pfAppleStar || strings.HasPrefix(l, pfAppleStar+" ") {
			return true
		}
	}
	return false
}

// parsePfAnchors says whether "pfctl -v -s Anchors" lists whitehat's anchor.
func parsePfAnchors(out string) bool {
	for _, l := range lines(out) {
		if l == pfAnchor {
			return true
		}
	}
	return false
}

// parsePfRules compares what the anchor holds with the two rules whitehat
// loads, and returns the lines that are not whitehat's.
func parsePfRules(out string) (loaded bool, other []string) {
	got := lines(out)
	for _, l := range got {
		if l != pfRules[0] && l != pfRules[1] {
			other = append(other, l)
		}
	}
	return len(got) == len(pfRules) && got[0] == pfRules[0] && got[1] == pfRules[1], other
}

// parsePfTables says whether "pfctl -a ... -s Tables" lists whitehat's table.
func parsePfTables(out string) bool {
	for _, l := range lines(out) {
		if l == pfTable {
			return true
		}
	}
	return false
}

// pfEntryAddr reads a table entry as one plain IPv4 address. A network, a
// negated entry ("!...") or an IPv6 address is not one whitehat adds.
func pfEntryAddr(e string) (netip.Addr, bool) {
	s := strings.TrimSuffix(e, "/32")
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() || a.String() != s {
		return netip.Addr{}, false
	}
	return a, true
}

func (p pfFirewall) view(ctx context.Context) (pfView, error) {
	var v pfView
	out, _, err := p.run(ctx, "", p.argvInfo()...)
	if err != nil {
		return v, err
	}
	if v.enabled, err = parsePfStatus(out); err != nil {
		return v, err
	}
	if out, _, err = p.run(ctx, "", p.argvMain()...); err != nil {
		return v, err
	}
	v.evaluated = parsePfMain(out)
	// The anchor is asked for only when it is there: pfctl fails, rather than
	// answering "nothing", for an anchor or a table that is not.
	if out, _, err = p.run(ctx, "", p.argvAnchors()...); err != nil {
		return v, err
	}
	if v.anchor = parsePfAnchors(out); !v.anchor {
		return v, nil
	}
	if out, _, err = p.run(ctx, "", p.argvRules()...); err != nil {
		return v, err
	}
	v.loaded, v.other = parsePfRules(out)
	if out, _, err = p.run(ctx, "", p.argvTables()...); err != nil {
		return v, err
	}
	if v.table = parsePfTables(out); !v.table {
		return v, nil
	}
	if out, _, err = p.run(ctx, "", p.argvShow()...); err != nil {
		return v, err
	}
	v.entries = lines(out)
	return v, nil
}

func (v pfView) facts() Facts {
	f := Facts{Profiles: 1, Group: fmt.Sprintf("whitehat's pf anchor %q", pfAnchor)}
	if !v.enabled {
		f.ProfilesOff = []string{"pf"}
	}
	if !v.evaluated {
		f.Notes = append(f.Notes, fmt.Sprintf("pf's main rules have no line %s (it is in the /etc/pf.conf macOS comes with), so whitehat's anchor %s is never reached", pfAppleStar, pfAnchor))
	}
	if v.anchor && !v.loaded {
		f.Notes = append(f.Notes, fmt.Sprintf("whitehat's pf anchor %s does not hold exactly the two block rules whitehat loads, so the addresses in its table are not blocked", pfAnchor))
	}
	if len(v.other) > 0 {
		f.Notes = append(f.Notes, fmt.Sprintf("whitehat's pf anchor %s holds rules whitehat did not load: %s", pfAnchor, strings.Join(v.other, "; ")))
	}
	reached := v.enabled && v.evaluated
	action := ""
	if v.loaded {
		action = "Block"
	}
	for _, e := range v.entries {
		a, ok := pfEntryAddr(e)
		if !ok {
			f.Rules = append(f.Rules, Rule{Name: fmt.Sprintf("table <%s> entry %s", pfTable, e), Enabled: reached, Action: action, Remote: e})
			continue
		}
		f.Rules = append(f.Rules,
			Rule{Name: ruleName("in", a), Enabled: reached, Action: action, Direction: "Inbound", Remote: a.String()},
			Rule{Name: ruleName("out", a), Enabled: reached, Action: action, Direction: "Outbound", Remote: a.String()})
	}
	return f
}

func (p pfFirewall) look(ctx context.Context) (Facts, error) {
	v, err := p.view(ctx)
	if err != nil {
		return Facts{}, err
	}
	return v.facts(), nil
}

// add puts the address into the table. pf has one entry for both
// directions, so it is added whichever of in and out is asked for.
func (p pfFirewall) add(ctx context.Context, a netip.Addr, in, out string) error {
	if err := checkAdd(a, in, out); err != nil || (in == "" && out == "") {
		return err
	}
	v, err := p.view(ctx)
	if err != nil {
		return err
	}
	if !v.loaded {
		if _, _, err := p.run(ctx, pfRuleset, p.argvLoad()...); err != nil {
			return fmt.Errorf("could not load whitehat's rules into the pf anchor %s: %w", pfAnchor, err)
		}
	}
	if _, _, err := p.run(ctx, "", p.argvTable("add", a)...); err != nil {
		return fmt.Errorf("could not add %s to the pf table %s: %w", a, pfTable, err)
	}
	// pf on, with a reference of whitehat's own. When pf is off, a token
	// kept from before is dead (turning pf off ends every reference), so a
	// new one is taken. When pf is on and whitehat holds one, nothing is done.
	if _, held := p.tokens.load(); v.enabled && held {
		return nil
	}
	stdout, stderr, err := p.run(ctx, "", p.argvEnable()...)
	if err != nil {
		return fmt.Errorf("could not turn pf on: %w", err)
	}
	// A token that cannot be read or kept leaves pf on after the last undo,
	// which takes nothing away; the block itself is in place, so it is not
	// an error of the block.
	if token, ok := parsePfToken(stdout + "\n" + stderr); ok {
		p.tokens.save(token)
	}
	return nil
}

// remove takes the named addresses out of the table. When the table is then
// empty, it takes whitehat's two rules and its table out of the anchor and
// gives back whitehat's reference to pf.
func (p pfFirewall) remove(ctx context.Context, names []string) error {
	if err := checkNames(names); err != nil {
		return err
	}
	v, err := p.view(ctx)
	if err != nil {
		return err
	}
	there := map[netip.Addr]bool{}
	for _, e := range v.entries {
		if a, ok := pfEntryAddr(e); ok {
			there[a] = true
		}
	}
	var del []netip.Addr
	for _, a := range namedAddrs(names) {
		if there[a] {
			del = append(del, a)
		}
	}
	if len(del) > 0 {
		if _, _, err := p.run(ctx, "", p.argvTable("delete", del...)...); err != nil {
			return fmt.Errorf("could not take %v out of the pf table %s: %w", del, pfTable, err)
		}
		if v, err = p.view(ctx); err != nil {
			return err
		}
	}
	if len(v.entries) == 0 {
		p.teardown(ctx, v)
	}
	return nil
}

// teardown leaves pf as it was before whitehat's first block. Its failures
// are not those of a block (nothing is blocked any more), so they are not
// reported: at worst an empty anchor stays, or pf stays on.
func (p pfFirewall) teardown(ctx context.Context, v pfView) {
	if v.anchor {
		p.run(ctx, "", p.argvFlush()...)
		if v.table {
			p.run(ctx, "", p.argvKill()...)
		}
	}
	if token, ok := p.tokens.load(); ok {
		p.run(ctx, "", p.argvRelease(token)...)
		p.tokens.drop()
	}
}
