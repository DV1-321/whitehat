// Package contain blocks one source address at this computer's own firewall
// after a tripwire fired, and takes the block off again.
//
// What keeps it narrow:
//   - it acts only on the computer it runs on, with that person's
//     administrator rights; whitehat still holds no credentials for any host;
//   - it blocks one plain IPv4 address at a time, with one inbound and one
//     outbound block rule, and never more than MaxBlocks addresses;
//   - it refuses this computer's own addresses, the default gateway, the
//     Tailscale range and every address the caller says never to block (the
//     caller passes every charter host's addresses), so a forged source
//     cannot make the computer cut itself off from its own network;
//   - the rule names are fixed and built only from the four numbers of the
//     address. On Windows the commands are constants, and the address and
//     the names reach them through environment variables, never as part of
//     the text. On Linux (nft, or iptables) and macOS (pfctl) the programs are
//     run from fixed paths with a fixed list of arguments, never through a
//     shell, and the address is one argument of its own, after netip has read
//     it (unix.go, unix_nft.go, unix_ipt.go, unix_pf.go);
//   - the record (containment.json) is written before anything is changed,
//     and undo removes only rules the record names, and only when the name
//     has the fixed form. A record that names anything else is refused whole;
//   - the record is not trusted to say what is blocked: the firewall is
//     asked which rules really exist, and a difference is reported.
//
// What it does not do:
//   - an administrator, or anything running as one, can delete the rules;
//   - a block rule does nothing while the firewall is off, so the Windows
//     profiles are checked and reported (never changed). macOS keeps pf off
//     unless something turns it on, so there a block turns pf on with a
//     reference of whitehat's own, which the last undo gives back;
//   - an address on a local network can be forged. Someone can send traffic
//     that claims to come from the printer or the router, which is why the
//     never-block list exists;
//   - it does not end a process. That is left out on purpose: ending a
//     process cannot be undone and destroys the evidence held in its memory;
//   - it does not stop anyone who can write the environment folder from
//     editing the record, for example to make a block expire early. Keeping
//     that folder closed is the caller's job;
//   - it does nothing on systems other than Windows, Linux and macOS, and
//     says so.
//
// The Linux and macOS paths are tested against recorded output of nft,
// iptables and pfctl. The Linux path was also tried once on a real firewall:
// Ubuntu 26.04 under WSL 2, with nft 1.1.6 and with iptables 1.8.11
// (nf_tables), by the opt-in trial in real_linux_test.go. iptables-legacy,
// other distributions and macOS are untried: the pf path has never run on a
// real Mac.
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
	"sort"
	"strings"
	"time"

	"whitehat/internal/safefile"
)

const (
	// FileName is the record kept in the environment folder.
	FileName = "containment.json"
	// RefusedName is where a record that was refused is set aside.
	RefusedName = "containment.refused.json"
	// Group is the firewall group every rule of this package belongs to.
	Group = "whitehat containment"
	// MaxBlocks is the most addresses blocked at one time.
	MaxBlocks = 16

	namePrefix = "whitehat-contain-"
	maxRecord  = 1 << 20 // bytes; a real record is a few kilobytes
	maxEntries = 256     // a real record has at most MaxBlocks
)

// The commands. Each is a constant: no value is ever written into the text.
// The address and the rule names are read from environment variables, and
// PowerShell does not parse the content of a variable as a command.
const (
	envAddr  = "WHITEHAT_CONTAIN_ADDR"
	envIn    = "WHITEHAT_CONTAIN_IN"
	envOut   = "WHITEHAT_CONTAIN_OUT"
	envNames = "WHITEHAT_CONTAIN_NAMES"

	// psLook reads and changes nothing: the firewall profiles, the default
	// routes, and the rules of the group with the address each one names.
	psLook = `$ErrorActionPreference = 'Stop'
Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { ('profile', $_.Enabled, $_.Name) -join '|' }
try { $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0') } catch { if ($_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*') { $routes = @() } else { throw } }
$routes | ForEach-Object { ('gateway', $_.NextHop) -join '|' }
try { $rules = @(Get-NetFirewallRule -Group 'whitehat containment') } catch { if ($_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*') { $rules = @() } else { throw } }
$rules | ForEach-Object { $f = $_ | Get-NetFirewallAddressFilter
 ('rule', $_.Enabled, $_.Action, $_.Direction, ($f.RemoteAddress -join ','), $_.Name) -join '|' }
'done'`

	// psAdd creates the inbound rule, the outbound rule, or both: a name
	// that is empty is skipped.
	psAdd = `$ErrorActionPreference = 'Stop'
if ($env:WHITEHAT_CONTAIN_IN) { $null = New-NetFirewallRule -Name $env:WHITEHAT_CONTAIN_IN -DisplayName $env:WHITEHAT_CONTAIN_IN -Group 'whitehat containment' -Direction Inbound -Action Block -RemoteAddress $env:WHITEHAT_CONTAIN_ADDR -Profile Any -Enabled True }
if ($env:WHITEHAT_CONTAIN_OUT) { $null = New-NetFirewallRule -Name $env:WHITEHAT_CONTAIN_OUT -DisplayName $env:WHITEHAT_CONTAIN_OUT -Group 'whitehat containment' -Direction Outbound -Action Block -RemoteAddress $env:WHITEHAT_CONTAIN_ADDR -Profile Any -Enabled True }
'done'`

	// psRemove removes rules by exact name, one at a time.
	psRemove = `$ErrorActionPreference = 'Stop'
foreach ($n in ($env:WHITEHAT_CONTAIN_NAMES -split ',')) { Remove-NetFirewallRule -Name $n }
'done'`
)

// scripts is every command the package can run; the tests read it.
var scripts = map[string]string{"look": psLook, "add": psAdd, "remove": psRemove}

// Entry is one blocked address in the record.
type Entry struct {
	Address string     `json:"address"`
	In      string     `json:"rule_in"`
	Out     string     `json:"rule_out"`
	At      time.Time  `json:"at"`
	Until   *time.Time `json:"until,omitempty"` // absent: until undone
	// Confirmed says both rules were seen in the firewall, enabled, blocking
	// this address, when the record was last written. Status and Block set
	// it afresh from the firewall in what they return.
	Confirmed bool   `json:"confirmed"`
	Note      string `json:"note,omitempty"`
}

type record struct {
	Updated time.Time `json:"updated"`
	Blocks  []Entry   `json:"blocks"`
}

// Rule is one firewall rule of the group, as the firewall reports it. On
// Linux and macOS, where rules have no such fields, Look fills them in from
// what the firewall really holds: Enabled only when the rule is reached
// (its chain is hooked in, pf is on and evaluates the anchor), Action
// "Block" only when the rule is exactly the one whitehat makes, and Remote
// the address it matches.
type Rule struct {
	Name      string
	Enabled   bool
	Action    string // "Block" or "Allow"
	Direction string // "Inbound" or "Outbound"
	Remote    string // the remote address, as the firewall prints it
}

// Facts is what the operating system says now. Nothing in it comes from the
// record.
type Facts struct {
	Own         []netip.Prefix // this computer's addresses, with their networks
	Gateways    []netip.Addr   // next hops of the default routes
	Rules       []Rule         // every rule in the group
	Profiles    int            // how many firewall profiles were reported
	ProfilesOff []string       // the ones that are off
	// Group says, in words, where whitehat's rules are kept, for example
	// "whitehat's nftables table ..."; "" is the Windows group.
	Group string
	// Notes is what the firewall showed that a person should know, in words.
	Notes []string
}

// System is what the package needs from the operating system. Tests replace it.
type System interface {
	// Look reads; it changes nothing.
	Look(ctx context.Context) (Facts, error)
	// Add creates block rules for addr. An empty name is skipped.
	Add(ctx context.Context, addr netip.Addr, in, out string) error
	// Remove removes rules by exact name.
	Remove(ctx context.Context, names []string) error
}

// Options for Block.
type Options struct {
	Never []netip.Prefix // never blocked: the caller passes every charter host's addresses
	Sys   System         // nil: this operating system
	For   time.Duration  // 0: until undone
}

// State is what is blocked, checked against the firewall.
type State struct {
	Blocks      []Entry      // the record's blocks; Confirmed is what the firewall says now
	Already     bool         // Block only: the address was blocked before the call
	Gone        []netip.Addr // Undo only: the addresses whose block is off now
	Unrecorded  []string     // rules in the group that the record does not name
	ProfilesOff []string     // firewall profiles that are off: a block does nothing there
	Refused     string       // why the record was refused, if it was
	Notes       []string     // every difference between record and firewall, in words
}

// ErrRecord marks a record that was refused whole.
var ErrRecord = errors.New("the containment record was refused")

// ErrNotBlocked says that neither the record nor the firewall has a block of
// the address: there is nothing to take off.
var ErrNotBlocked = errors.New("it is not blocked")

var (
	tailnet   = netip.MustParsePrefix("100.64.0.0/10")
	thisNet   = netip.MustParsePrefix("0.0.0.0/8")
	reserved  = netip.MustParsePrefix("240.0.0.0/4")
	broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	nameRe    = regexp.MustCompile(`^whitehat-contain-(in|out)-([0-9]{1,3})-([0-9]{1,3})-([0-9]{1,3})-([0-9]{1,3})$`)
)

// ruleName builds a rule name from the four numbers of the address and
// nothing else. dir is "in" or "out".
func ruleName(dir string, a netip.Addr) string {
	b := a.As4()
	return fmt.Sprintf("%s%s-%d-%d-%d-%d", namePrefix, dir, b[0], b[1], b[2], b[3])
}

// nameAddr reads a rule name back. It is true only for a name ruleName would
// build: "whitehat-contain-in-010-0-0-1" and "...-999-0-0-1" are not.
func nameAddr(name string) (dir string, a netip.Addr, ok bool) {
	m := nameRe.FindStringSubmatch(name)
	if m == nil {
		return "", netip.Addr{}, false
	}
	a, err := netip.ParseAddr(m[2] + "." + m[3] + "." + m[4] + "." + m[5])
	if err != nil || !a.Is4() || ruleName(m[1], a) != name {
		return "", netip.Addr{}, false
	}
	return m[1], a, true
}

func path(env string) string { return filepath.Join(env, FileName) }

// load reads the record. A missing file is an empty record. A record that is
// not exactly what this package writes is refused whole: every entry must be
// a plain IPv4 address with the two rule names that belong to it.
func load(env string) (record, error) {
	var r record
	refuse := func(format string, a ...any) (record, error) {
		return record{}, fmt.Errorf("%w: %s: %s", ErrRecord, path(env), fmt.Sprintf(format, a...))
	}
	st, err := os.Lstat(path(env))
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return refuse("%v", err)
	}
	if !st.Mode().IsRegular() {
		return refuse("it is not a plain file")
	}
	if st.Size() > maxRecord {
		return refuse("it is too large to be a record")
	}
	b, err := os.ReadFile(path(env))
	if err != nil {
		return refuse("%v", err)
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return refuse("it is not a record: %v", err)
	}
	if len(r.Blocks) > maxEntries {
		return refuse("it lists %d blocks", len(r.Blocks))
	}
	seen := map[string]bool{}
	for _, e := range r.Blocks {
		a, err := netip.ParseAddr(e.Address)
		if err != nil || !a.Is4() || a.String() != e.Address {
			return refuse("%q is not a plain IPv4 address", e.Address)
		}
		if e.In != ruleName("in", a) || e.Out != ruleName("out", a) {
			return refuse("it names the rules %q and %q for %s; only %s and %s can belong to that address", e.In, e.Out, a, ruleName("in", a), ruleName("out", a))
		}
		if seen[e.Address] {
			return refuse("%s is listed twice", a)
		}
		seen[e.Address] = true
	}
	return r, nil
}

func save(env string, r record, now time.Time) error {
	r.Updated = now
	if r.Blocks == nil {
		r.Blocks = []Entry{}
	}
	b, _ := json.MarshalIndent(r, "", " ")
	return safefile.Write(path(env), append(b, '\n'), 0o640)
}

// setAside moves a refused record out of the way, keeping it to be looked at.
func setAside(env string) {
	if os.Rename(path(env), filepath.Join(env, RefusedName)) != nil {
		os.Remove(path(env))
	}
}

func (e Entry) addr() netip.Addr { a, _ := netip.ParseAddr(e.Address); return a }

func (r record) find(a netip.Addr) int {
	for i, e := range r.Blocks {
		if e.Address == a.String() {
			return i
		}
	}
	return -1
}

// live is the firewall's rules by name.
type live map[string]Rule

func index(f Facts) live {
	l := live{}
	for _, r := range f.Rules {
		if _, dup := l[r.Name]; !dup {
			l[r.Name] = r
		}
	}
	return l
}

// good says the rule of that name is there, enabled, and blocks a in the
// direction its name says.
func (l live) good(dir string, a netip.Addr) bool {
	r, ok := l[ruleName(dir, a)]
	want := map[string]string{"in": "Inbound", "out": "Outbound"}[dir]
	return ok && r.Enabled && r.Action == "Block" && r.Direction == want && remoteIs(r.Remote, a)
}

func (l live) has(dir string, a netip.Addr) bool { _, ok := l[ruleName(dir, a)]; return ok }

func (l live) both(a netip.Addr) bool { return l.good("in", a) && l.good("out", a) }

// addrs is every address that has at least one rule of the fixed form.
func (l live) addrs() []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for name := range l {
		if _, a, ok := nameAddr(name); ok && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// remoteIs compares the address the firewall prints with a. Windows prints a
// single address plainly; the two mask forms are accepted too.
func remoteIs(remote string, a netip.Addr) bool {
	s := strings.TrimSpace(remote)
	return s == a.String() || s == a.String()+"/32" || s == a.String()+"/255.255.255.255"
}

// report compares the record with the firewall.
func report(r record, f Facts) State {
	l := index(f)
	st := State{ProfilesOff: f.ProfilesOff}
	named := map[string]bool{}
	for _, e := range r.Blocks {
		a := e.addr()
		named[e.In], named[e.Out] = true, true
		e.Confirmed = l.both(a)
		if !e.Confirmed {
			for _, dir := range []string{"in", "out"} {
				switch {
				case !l.has(dir, a):
					st.Notes = append(st.Notes, fmt.Sprintf("the record says %s is blocked, but the firewall has no rule %s", a, ruleName(dir, a)))
				case !l.good(dir, a):
					st.Notes = append(st.Notes, fmt.Sprintf("the rule %s is in the firewall but it is disabled or was changed; it does not block %s", ruleName(dir, a), a))
				}
			}
		}
		st.Blocks = append(st.Blocks, e)
	}
	group := groupWords(f)
	for _, rule := range f.Rules {
		if named[rule.Name] {
			continue
		}
		st.Unrecorded = append(st.Unrecorded, rule.Name)
		if _, a, ok := nameAddr(rule.Name); ok {
			st.Notes = append(st.Notes, fmt.Sprintf("the firewall has the rule %s (for %s) but the record does not name it", rule.Name, a))
		} else {
			st.Notes = append(st.Notes, fmt.Sprintf("the firewall has a rule %q in %s that whitehat did not make; whitehat will not touch it", rule.Name, group))
		}
	}
	sort.Strings(st.Unrecorded)
	st.Notes = append(st.Notes, f.Notes...)
	switch {
	case f.Profiles == 0:
		st.Notes = append(st.Notes, "the firewall did not report its profiles, so whether it is on is not known")
	case len(f.ProfilesOff) > 0:
		st.Notes = append(st.Notes, fmt.Sprintf("the firewall is off for %s; a block rule does nothing there until the firewall is turned on", strings.Join(f.ProfilesOff, ", ")))
	}
	return st
}

// groupWords says where whitehat's rules are kept: what the firewall said, or
// the Windows group.
func groupWords(f Facts) string {
	if f.Group != "" {
		return f.Group
	}
	return fmt.Sprintf("the group %q", Group)
}

// check is every refusal that needs nothing from the operating system.
func check(addr netip.Addr, never []netip.Prefix) error {
	switch {
	case !addr.IsValid():
		return errors.New("that is not an address; nothing was blocked")
	case addr.Is4In6() || addr.Zone() != "":
		return fmt.Errorf("%s is not a plain IPv4 address; nothing was blocked", addr)
	case addr.Is6():
		return fmt.Errorf("%s is an IPv6 address; whitehat blocks only IPv4 addresses for now", addr)
	case addr.IsUnspecified() || thisNet.Contains(addr):
		return fmt.Errorf("%s is not the address of a computer (it means \"this network\"); nothing was blocked", addr)
	case addr.IsLoopback():
		return fmt.Errorf("%s is this computer's own loopback address; nothing was blocked", addr)
	case addr.IsLinkLocalUnicast():
		return fmt.Errorf("%s is a link-local address, which any device takes when it has no other; nothing was blocked", addr)
	case addr.IsMulticast():
		return fmt.Errorf("%s is a multicast address, not one computer; nothing was blocked", addr)
	case addr == broadcast || reserved.Contains(addr):
		return fmt.Errorf("%s is a broadcast or reserved address, not one computer; nothing was blocked", addr)
	case tailnet.Contains(addr):
		return fmt.Errorf("%s is in the Tailscale range (100.64.0.0/10), which your own devices use; nothing was blocked", addr)
	}
	for _, p := range never {
		if p.IsValid() && p.Contains(addr) {
			return fmt.Errorf("%s is on the never-block list (%s): it belongs to a host in the charter; nothing was blocked", addr, p)
		}
	}
	return nil
}

// checkLocal refuses this computer's own addresses, the ends of its own
// networks, and the default gateway.
func checkLocal(addr netip.Addr, f Facts) error {
	if len(f.Own) == 0 {
		return errors.New("this computer's own addresses could not be read, so whitehat cannot tell whether the address is its own; nothing was blocked")
	}
	for _, p := range f.Own {
		if !p.Addr().Is4() {
			continue
		}
		if p.Addr() == addr {
			return fmt.Errorf("%s is this computer's own address; nothing was blocked", addr)
		}
		if p.Bits() < 31 && p.Contains(addr) && (addr == p.Masked().Addr() || addr == last(p)) {
			return fmt.Errorf("%s is the network or broadcast address of %s, not one computer; nothing was blocked", addr, p.Masked())
		}
	}
	for _, g := range f.Gateways {
		if g == addr {
			return fmt.Errorf("%s is this computer's default gateway; blocking it would cut this computer off; nothing was blocked", addr)
		}
	}
	return nil
}

// last is the highest address of an IPv4 network.
func last(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(b)
}

// Block blocks addr in both directions. The caller has already checked the
// charter and that this is wanted. The State is returned with an error too,
// when there is something to say about what was tried.
func Block(ctx context.Context, env string, addr netip.Addr, opt Options, now time.Time) (State, error) {
	if opt.Sys == nil {
		opt.Sys = local{}
	}
	if err := check(addr, opt.Never); err != nil {
		return State{}, err
	}
	facts, err := opt.Sys.Look(ctx)
	if err != nil {
		return State{}, fmt.Errorf("could not read this computer's addresses and firewall: %w; nothing was blocked", err)
	}
	if err := checkLocal(addr, facts); err != nil {
		return State{}, err
	}
	l := index(facts)

	// The record is not allowed to stop a block. One that was refused is set
	// aside and written again from what the firewall really has.
	var notes []string
	refused := ""
	rec, err := load(env)
	if err != nil {
		refused = err.Error()
		notes = append(notes, refused+"; it was set aside as "+RefusedName+" and a new record was made from the firewall")
		setAside(env)
		rec = adopt(record{}, l, now, "found in the firewall; the earlier record was refused")
	}
	// Nor may it fake one: an entry with no rule behind it is dropped, so it
	// neither counts toward the limit nor passes for a block.
	kept := rec.Blocks[:0:0]
	for _, e := range rec.Blocks {
		a := e.addr()
		if !l.has("in", a) && !l.has("out", a) {
			if a != addr {
				notes = append(notes, fmt.Sprintf("the record said %s was blocked, but the firewall has no rule for it; the entry was dropped", a))
			} else {
				notes = append(notes, fmt.Sprintf("the record said %s was already blocked, but the firewall has no rule for it; the rules are made now", a))
			}
			continue
		}
		kept = append(kept, e)
	}
	rec.Blocks = kept

	finish := func(already bool, err error) (State, error) {
		st := report(rec, facts)
		st.Already, st.Refused = already, refused
		st.Notes = append(notes, st.Notes...)
		return st, err
	}

	if l.both(addr) {
		i := rec.find(addr)
		if i < 0 {
			rec.Blocks = append(rec.Blocks, entry(addr, now, opt.For, "found in the firewall; the record did not name it"))
			i = len(rec.Blocks) - 1
		}
		rec.Blocks[i].Confirmed = true
		rec.Blocks[i].lengthen(opt.For, now)
		if err := keepBlock(addr, rec.Blocks[i].Until); err != nil {
			notes = append(notes, keptNote(err))
		}
		return finish(true, save(env, rec, now))
	}

	// The limit counts what the firewall has, not what the record says.
	active := 0
	for _, a := range l.addrs() {
		if a != addr {
			active++
		}
	}
	if active >= MaxBlocks {
		st, _ := finish(false, nil)
		return st, fmt.Errorf("%d addresses are blocked already, which is the most whitehat keeps (%d); take one off first; %s was not blocked", active, MaxBlocks, addr)
	}

	// Write the record first, so the way back exists even if the next step
	// is interrupted.
	i := rec.find(addr)
	if i < 0 {
		rec.Blocks = append(rec.Blocks, entry(addr, now, opt.For, ""))
		i = len(rec.Blocks) - 1
	}
	rec.Blocks[i].Confirmed = false
	rec.Blocks[i].Note = "block started; the rules are not confirmed yet"
	if err := save(env, rec, now); err != nil {
		return finish(false, fmt.Errorf("could not write the record, so nothing was blocked: %w", err))
	}

	// A rule of ours that is there but disabled or changed is replaced.
	in, out := "", ""
	var stale []string
	if !l.good("in", addr) {
		if in = ruleName("in", addr); l.has("in", addr) {
			stale = append(stale, in)
		}
	}
	if !l.good("out", addr) {
		if out = ruleName("out", addr); l.has("out", addr) {
			stale = append(stale, out)
		}
	}
	fail := func(what string, err error) (State, error) {
		rec.Blocks[i].Note = what + ": " + err.Error()
		save(env, rec, now)
		if after, lerr := opt.Sys.Look(ctx); lerr == nil {
			facts = after
		}
		return finish(false, fmt.Errorf("%s: %w. %s is not fully blocked. %s", what, err, addr, needAdmin))
	}
	if len(stale) > 0 {
		if err := opt.Sys.Remove(ctx, stale); err != nil {
			return fail("could not replace a changed rule", err)
		}
	}
	if err := opt.Sys.Add(ctx, addr, in, out); err != nil {
		return fail("could not create the block rules", err)
	}

	// Believe the firewall, not the command's exit.
	after, err := opt.Sys.Look(ctx)
	if err != nil {
		return fail("the rules were created but the firewall could not be read back", err)
	}
	facts = after
	if !index(facts).both(addr) {
		return fail("the firewall does not show the rules", errors.New("the command reported no error, but the rules are missing, disabled or different"))
	}
	rec.Blocks[i].Confirmed, rec.Blocks[i].Note = true, ""
	if err := keepBlock(addr, rec.Blocks[i].Until); err != nil {
		notes = append(notes, keptNote(err))
	}
	return finish(false, save(env, rec, now))
}

// needAdmin and manual, the words for what the firewall needs and for doing
// it by hand, are each system's own: contain_windows.go, contain_linux.go,
// contain_darwin.go, contain_other.go.

func entry(a netip.Addr, now time.Time, d time.Duration, note string) Entry {
	e := Entry{Address: a.String(), In: ruleName("in", a), Out: ruleName("out", a), At: now, Note: note}
	if d > 0 {
		until := now.Add(d)
		e.Until = &until
	}
	return e
}

// lengthen has a block that is there already last as long as is asked for now
// (0: until it is undone). It never makes one shorter: that is what taking it
// off is for.
func (e *Entry) lengthen(d time.Duration, now time.Time) {
	if e.Until == nil {
		return
	}
	if d <= 0 {
		e.Until = nil
	} else if until := now.Add(d); until.After(*e.Until) {
		e.Until = &until
	}
}

// adopt adds to the record every address the firewall has a rule of the
// fixed form for and the record does not name.
func adopt(rec record, l live, now time.Time, note string) record {
	for _, a := range l.addrs() {
		if rec.find(a) < 0 {
			e := entry(a, now, 0, note)
			e.Confirmed = l.both(a)
			rec.Blocks = append(rec.Blocks, e)
		}
	}
	return rec
}

// Adopt writes into the record the rules of the fixed form that the firewall
// has and the record does not name, so that Undo can remove them. It is for
// a person to ask for, after Status showed such rules: for example when the
// record was lost or refused. A refused record is set aside first. It
// changes no firewall rule.
func Adopt(ctx context.Context, env string, sys System, now time.Time) (State, error) {
	if sys == nil {
		sys = local{}
	}
	facts, err := sys.Look(ctx)
	if err != nil {
		return State{}, fmt.Errorf("could not read the firewall: %w", err)
	}
	rec, err := load(env)
	refused := ""
	if err != nil {
		refused = err.Error()
		setAside(env)
		rec = record{}
	}
	rec = adopt(rec, index(facts), now, "found in the firewall; taken into the record")
	st := report(rec, facts)
	st.Refused = refused
	for _, e := range st.Blocks {
		if e.Confirmed {
			if err := keepBlock(e.addr(), e.Until); err != nil {
				st.Notes = append(st.Notes, keptNote(err))
				break
			}
		}
	}
	return st, save(env, rec, now)
}

// Status reports what the record says and what the firewall really has. It
// writes nothing. The error is set only when the firewall could not be
// read; a refused record is reported in State.Refused and State.Notes.
func Status(ctx context.Context, env string, sys System) (State, error) {
	if sys == nil {
		sys = local{}
	}
	rec, lerr := load(env)
	facts, err := sys.Look(ctx)
	if err != nil {
		st := State{Blocks: rec.Blocks}
		if lerr != nil {
			st.Refused = lerr.Error()
		}
		return st, fmt.Errorf("could not read the firewall, so what is really blocked is not known: %w", err)
	}
	st := report(rec, facts)
	if lerr != nil {
		st.Refused = lerr.Error()
		st.Notes = append([]string{st.Refused}, st.Notes...)
	}
	return st, nil
}

// Undo takes the block off one address, or off all when addr is nil. It
// removes only rules of the fixed form: those the record names, and for one
// address also those the record has lost. It needs no charter permission: the
// caller decides.
func Undo(ctx context.Context, env string, addr *netip.Addr, sys System, now time.Time) (State, error) {
	rec, err := load(env)
	if err != nil {
		return State{Refused: err.Error()}, fmt.Errorf("%w; nothing was removed. See what the firewall has with the status, or remove the rules by hand: %s", err, manual)
	}
	if addr != nil && rec.find(*addr) < 0 {
		if sys == nil {
			sys = local{}
		}
		facts, err := sys.Look(ctx)
		if err != nil {
			return State{Blocks: rec.Blocks}, fmt.Errorf("could not read the firewall: %w; nothing was removed", err)
		}
		if l := index(facts); !l.has("in", *addr) && !l.has("out", *addr) {
			return State{Blocks: rec.Blocks}, fmt.Errorf("no block of %s by whitehat is recorded in %s, and the firewall has none: %w. Nothing was removed. %s", *addr, env, ErrNotBlocked, manual)
		}
		rec.Blocks = append(rec.Blocks, entry(*addr, now, 0, "found in the firewall; the record did not name it"))
	}
	if len(rec.Blocks) == 0 {
		return State{}, fmt.Errorf("no block by whitehat is recorded in %s; nothing was removed. %s", env, manual)
	}
	st, gone, err := remove(ctx, env, rec, sys, now, func(e Entry) bool { return addr == nil || e.Address == addr.String() })
	st.Gone = gone
	return st, err
}

// Expire takes off the blocks whose time is up. logged is what whitehat's log
// of changes says stands, and when each ends (the zero time: when somebody
// takes it off). For a block the log knows, the log decides, also when the
// record has lost it: the record is in the environment folder, where a
// program running as the owner can write. A block the log does not know, one
// of an earlier whitehat, ends as the record has it.
//
// gone are the addresses that were blocked and are not any more. found are
// the blocks that are in the firewall and still run, and that the log does
// not know: the caller logs them, so that from then on the log decides.
func Expire(ctx context.Context, env string, sys System, now time.Time, logged map[netip.Addr]time.Time) (gone []netip.Addr, found []Entry, err error) {
	rec, err := load(env)
	if err != nil {
		return nil, nil, fmt.Errorf("%w; nothing was removed", err)
	}
	past := func(end time.Time) bool { return !end.IsZero() && !now.Before(end) }
	due := func(e Entry) bool {
		if end, ok := logged[e.addr()]; ok {
			return past(end)
		}
		return e.Until != nil && past(*e.Until)
	}
	for a, end := range logged {
		if past(end) && a.Is4() && rec.find(a) < 0 {
			rec.Blocks = append(rec.Blocks, entry(a, now, 0, "the record did not name it"))
		}
	}
	some, unknown := false, false
	for _, e := range rec.Blocks {
		_, ok := logged[e.addr()]
		some, unknown = some || due(e), unknown || !ok
	}
	if !some && !unknown {
		return nil, nil, nil
	}
	if sys == nil {
		sys = local{}
	}
	facts, err := sys.Look(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("could not read the firewall: %w; nothing was removed", err)
	}
	l := index(facts)
	for _, e := range rec.Blocks {
		if _, ok := logged[e.addr()]; !ok && !due(e) && l.both(e.addr()) {
			found = append(found, e)
		}
	}
	if !some {
		return nil, found, nil
	}
	_, off, err := remove(ctx, env, rec, sys, now, due)
	for _, a := range off {
		// An entry with no rule behind it, which the log does not know either,
		// was no block: anybody can write one into the record.
		if _, ok := logged[a]; ok || l.has("in", a) || l.has("out", a) {
			gone = append(gone, a)
		}
	}
	return gone, found, err
}

// remove takes off the picked entries: the rules first, then the entries
// whose rules the firewall no longer has.
func remove(ctx context.Context, env string, rec record, sys System, now time.Time, pick func(Entry) bool) (State, []netip.Addr, error) {
	if sys == nil {
		sys = local{}
	}
	facts, err := sys.Look(ctx)
	if err != nil {
		return State{Blocks: rec.Blocks}, nil, fmt.Errorf("could not read the firewall: %w; nothing was removed", err)
	}
	l := index(facts)
	var names []string
	for _, e := range rec.Blocks {
		if !pick(e) {
			continue
		}
		for _, n := range []string{e.In, e.Out} {
			// Only a name of the fixed form, and only if it is really there.
			if _, _, ok := nameAddr(n); ok {
				if _, there := l[n]; there {
					names = append(names, n)
				}
			}
		}
	}
	var rmErr error
	if len(names) > 0 {
		rmErr = sys.Remove(ctx, names)
		after, err := sys.Look(ctx)
		if err != nil {
			if rmErr == nil {
				rmErr = fmt.Errorf("the rules were removed but the firewall could not be read back: %w", err)
			}
			return State{Blocks: rec.Blocks}, nil, fmt.Errorf("%w; the record was left as it was. %s", rmErr, manual)
		}
		facts, l = after, index(after)
	}
	var gone []netip.Addr
	var left []string
	kept := rec.Blocks[:0:0]
	for _, e := range rec.Blocks {
		a := e.addr()
		switch {
		case !pick(e):
			kept = append(kept, e)
		case l.has("in", a) || l.has("out", a):
			e.Confirmed, e.Note = l.both(a), "removing the block was tried and a rule is still there"
			kept = append(kept, e)
			left = append(left, e.Address)
		default:
			gone = append(gone, a)
		}
	}
	rec.Blocks = kept
	// A block that is off must not come back after a restart.
	keptErr := forgetBlocks(gone)
	if err := save(env, rec, now); err != nil {
		return report(rec, facts), gone, err
	}
	st := report(rec, facts)
	if keptErr != nil {
		st.Notes = append(st.Notes, fmt.Sprintf("the block is off, but whitehat's list of what to put back after a restart could not be changed (%v); it may come back when this computer restarts", keptErr))
	}
	if len(left) > 0 {
		if rmErr == nil {
			rmErr = errors.New("the command reported no error")
		}
		return st, gone, fmt.Errorf("the block on %s is still in the firewall: %w. %s %s", strings.Join(left, ", "), rmErr, needAdmin, manual)
	}
	return st, gone, nil
}

// parseLook reads the lines psLook prints. Own is filled in by the caller.
func parseLook(out string) (Facts, error) {
	var f Facts
	done := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		kind, rest, _ := strings.Cut(line, "|")
		switch kind {
		case "profile":
			on, name, _ := strings.Cut(rest, "|")
			f.Profiles++
			if on != "True" {
				f.ProfilesOff = append(f.ProfilesOff, name)
			}
		case "gateway":
			if a, err := netip.ParseAddr(rest); err == nil && a.Is4() && !a.IsUnspecified() {
				f.Gateways = append(f.Gateways, a)
			}
		case "rule":
			p := strings.SplitN(rest, "|", 5)
			if len(p) != 5 {
				return Facts{}, fmt.Errorf("the firewall's answer could not be read: %q", line)
			}
			f.Rules = append(f.Rules, Rule{Enabled: p[0] == "True", Action: p[1], Direction: p[2], Remote: p[3], Name: p[4]})
		case "done":
			done = true
		}
	}
	if !done {
		return Facts{}, errors.New("the firewall's answer was cut short")
	}
	return f, nil
}
