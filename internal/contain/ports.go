package contain

// Closing an incoming TCP port that nobody used, at this computer's own
// firewall, and opening it again.
//
// What keeps it narrow:
//   - one rule per port, of whitehat's own, named only from the port's
//     number (PortRuleName). It blocks new incoming TCP connections from
//     other computers to that port; connections this computer makes, and
//     connections from this computer to itself, stay as they were;
//   - the port is checked (1 to 65535) before anything runs, and again next
//     to the command: on Windows inside the PowerShell script, which reads it
//     from an environment variable, never from the text of the command; on
//     Linux nft is run from a fixed path with a fixed list of arguments,
//     never through a shell, and the port is an argument of its own, as
//     strconv prints a number;
//   - a rule is believed only when the firewall shows it exactly as whitehat
//     makes it: enabled, blocking, inbound, TCP, that port. A rule of that
//     name that was changed is replaced by ClosePort and is not listed by
//     ClosedPorts;
//   - OpenPort removes only the rule of that name.
//
// What it does not do:
//   - it does not stop the program that listens on the port; turning that
//     off in its own settings is the better fix, and the error words say so
//     where whitehat cannot close the port;
//   - a rule does nothing while the firewall is off (on Windows, for a
//     profile that is off); this is not checked here;
//   - an administrator, or anything running as one, can delete the rule;
//   - macOS and other systems: nothing is built (ErrPortsManual).
//
// The Windows commands were tried only for reading (the rule fields as
// Get-NetFirewallRule prints them); the nft commands were tried with nft
// 1.1.6 in a throwaway network namespace (ports_real_linux_test.go). Neither
// has closed a port on a real computer yet.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	portPrefix = "whitehat-unused-tcp-"
	// portGroup is the Windows firewall group of the port rules. It is not
	// the group of the containment rules (Group), so neither reads the
	// other's rules.
	portGroup = "whitehat"
	envPort   = "WHITEHAT_PORT"
	// nftPortsTable is whitehat's nftables table for closed ports, apart
	// from the containment table so that each can be removed whole.
	nftPortsTable = "whitehat_ports"
)

// PortRuleName is the name of whitehat's firewall rule for one closed port:
// "whitehat-unused-tcp-<port>".
func PortRuleName(port int) string { return portPrefix + strconv.Itoa(port) }

// ErrPortsManual says closing a port is not built on this system (macOS and
// others).
var ErrPortsManual = errors.New("whitehat cannot close a port on this system yet, so nothing was changed. Turn the service that uses the port off in its own settings instead (on a Mac: System Settings > General > Sharing)")

// checkPort lets through only a TCP port number.
func checkPort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%d is not a TCP port (1 to 65535); nothing was changed", port)
	}
	return nil
}

var portNameRe = regexp.MustCompile(`^whitehat-unused-tcp-([1-9][0-9]{0,4})$`)

// portOfName reads a rule name back. It is true only for a name PortRuleName
// would build: "whitehat-unused-tcp-080" and "...-70000" are not.
func portOfName(name string) (int, bool) {
	m := portNameRe.FindStringSubmatch(name)
	if m == nil {
		return 0, false
	}
	p, err := strconv.Atoi(m[1])
	if err != nil || checkPort(p) != nil || PortRuleName(p) != name {
		return 0, false
	}
	return p, true
}

// ClosePort blocks new incoming TCP connections from other computers to
// port, with one firewall rule of whitehat's own (PortRuleName). Connections
// from this computer to itself (loopback) stay possible, and connections
// this computer makes stay untouched. already is true when that rule was
// there before, exactly as whitehat makes it. port must be 1..65535, else an
// error and nothing is run.
func ClosePort(ctx context.Context, port int) (already bool, err error) {
	if err := checkPort(port); err != nil {
		return false, err
	}
	already, err = closePort(ctx, port)
	if err == nil {
		// Noted for after a restart (kept.go). The port is closed either way,
		// so a list that could not be written does not make this a failure.
		keepPort(port)
	}
	return already, err
}

// OpenPort removes whitehat's rule for port. No error when it is not there.
func OpenPort(ctx context.Context, port int) error {
	if err := checkPort(port); err != nil {
		return err
	}
	if err := openPort(ctx, port); err != nil {
		return err
	}
	if err := forgetPort(port); err != nil {
		return fmt.Errorf("port %d is open again, but whitehat's list of what to close again after a restart could not be changed, so it may be closed again when this computer restarts: %w", port, err)
	}
	return nil
}

// ClosedPorts lists, sorted, the ports whose whitehat rule is in place now:
// there, and exactly as ClosePort makes it. A rule of whitehat's name that
// was disabled or changed blocks nothing for sure, so it is left out;
// ClosePort replaces it and OpenPort removes it.
func ClosedPorts(ctx context.Context) ([]int, error) { return closedPorts(ctx) }

// ---- Windows ----

// The Windows commands. Each is a constant, built only from constants: no
// value is ever written into the text. The port is read from the
// environment variable WHITEHAT_PORT and checked again by the script, so a
// value that is not a port number never reaches a cmdlet.
const (
	// psPortFormat prints one rule as a line of fields. A rule exactly as
	// ClosePort makes it prints portLine(port).
	psPortFormat = `function Format-WhitehatPortRule ($r) {
 $f = $r | Get-NetFirewallPortFilter
 $a = $r | Get-NetFirewallAddressFilter
 ('rule', $r.Name, $r.Enabled, $r.Action, $r.Direction, $r.Profile, $f.Protocol, ($f.LocalPort -join ','), ($a.RemoteAddress -join ',')) -join '|'
}
`

	// psPortHead checks the port, makes the rule's name from it, and reads
	// that one rule ("none" when it is not there).
	psPortHead = `$ErrorActionPreference = 'Stop'
$port = $env:WHITEHAT_PORT
if ($port -cnotmatch '^[1-9][0-9]{0,4}\z' -or [int]$port -gt 65535) { throw 'refused: not a TCP port' }
$name = 'whitehat-unused-tcp-' + $port
` + psPortFormat + `function Read-WhitehatPortRule {
 try { $r = Get-NetFirewallRule -Name $name } catch { if ($_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*') { return 'none' } throw }
 Format-WhitehatPortRule $r
}
`

	// psPortClose leaves the rule when it is exactly whitehat's, else
	// replaces it (or makes it), and reads it back.
	psPortClose = psPortHead + `$want = ('rule', $name, 'True', 'Block', 'Inbound', 'Any', 'TCP', $port, 'Any') -join '|'
$before = Read-WhitehatPortRule
if ($before -cne $want) {
 if ($before -cne 'none') { Remove-NetFirewallRule -Name $name }
 $null = New-NetFirewallRule -Name $name -DisplayName ('whitehat: incoming TCP port ' + $port + ' closed (nobody used it)') -Group 'whitehat' -Direction Inbound -Protocol TCP -LocalPort $port -Action Block -Profile Any -Enabled True
}
('before', $before) -join '|'
('after', (Read-WhitehatPortRule)) -join '|'
'done'`

	// psPortOpen removes the rule by its exact name, and reads it back.
	psPortOpen = psPortHead + `try { Remove-NetFirewallRule -Name $name } catch { if ($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*') { throw } }
('after', (Read-WhitehatPortRule)) -join '|'
'done'`

	// psPortList reads every rule whose name has whitehat's port prefix. It
	// takes no value and changes nothing.
	psPortList = `$ErrorActionPreference = 'Stop'
` + psPortFormat + `foreach ($r in @(Get-NetFirewallRule -Name 'whitehat-unused-tcp-*')) { Format-WhitehatPortRule $r }
'done'`
)

// portScripts is every port command; the tests read it.
var portScripts = map[string]string{"close": psPortClose, "open": psPortOpen, "list": psPortList}

// portLine is the line the scripts print for the rule of port when it is
// exactly as ClosePort makes it.
func portLine(port int) string {
	return strings.Join([]string{"rule", PortRuleName(port), "True", "Block", "Inbound", "Any", "TCP", strconv.Itoa(port), "Any"}, "|")
}

// psField is the rest of the line of the script's answer that starts with
// key and "|".
func psField(out, key string) (string, bool) {
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), key+"|"); ok {
			return rest, true
		}
	}
	return "", false
}

// psDone says the script's answer ends with its last line, "done".
func psDone(out string) error {
	if !strings.HasSuffix(strings.TrimSpace(out), "done") {
		return errors.New("the firewall's answer was cut short")
	}
	return nil
}

// portClosed reads psPortClose's answer.
func portClosed(out string, port int) (already bool, err error) {
	if err := psDone(out); err != nil {
		return false, err
	}
	before, ok1 := psField(out, "before")
	after, ok2 := psField(out, "after")
	if !ok1 || !ok2 {
		return false, fmt.Errorf("the firewall's answer could not be read: %s", clip(out))
	}
	if after != portLine(port) {
		return false, fmt.Errorf("the command reported no error, but the firewall does not show the rule %s as whitehat makes it (it shows %q), so TCP port %d may still be open", PortRuleName(port), after, port)
	}
	return before == portLine(port), nil
}

// portOpened reads psPortOpen's answer.
func portOpened(out string, port int) error {
	if err := psDone(out); err != nil {
		return err
	}
	after, ok := psField(out, "after")
	if !ok {
		return fmt.Errorf("the firewall's answer could not be read: %s", clip(out))
	}
	if after != "none" {
		return fmt.Errorf("the command reported no error, but the rule %s is still in the firewall", PortRuleName(port))
	}
	return nil
}

// parsePortList reads psPortList's answer: the ports whose rule is exactly
// whitehat's, sorted, each once.
func parsePortList(out string) ([]int, error) {
	if err := psDone(out); err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	var ports []int
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		p := strings.SplitN(line, "|", 3)
		if len(p) < 2 || p[0] != "rule" {
			continue
		}
		if port, ok := portOfName(p[1]); ok && line == portLine(port) && !seen[port] {
			seen[port] = true
			ports = append(ports, port)
		}
	}
	sort.Ints(ports)
	return ports, nil
}

// ---- Linux: nftables ----
//
// whitehat keeps closed ports in a table of its own, "inet whitehat_ports",
// with one base chain, input, hooked in at priority -5 with policy accept.
// Each closed port has one rule:
//
//	iifname != "lo" tcp dport <port> ct state new drop comment "whitehat-unused-tcp-<port>"
//
// The inet family covers IPv4 and IPv6. A drop in any base chain is final
// in nftables, whatever other tables accept. Connections already open stay
// (ct state new), and so does everything that arrives on the loopback
// interface, which on Linux is also where a connection from this computer
// to one of its own addresses arrives. The table is removed when its last
// rule is.

// nftPortsSetup makes the table and its chain, or leaves them as they are.
// It is fixed text and reaches nft on its standard input ("nft -f -").
const nftPortsSetup = `table inet whitehat_ports {
	chain input {
		type filter hook input priority -5; policy accept;
	}
}
`

type nftPorts struct {
	bin string // one of nftPaths
	run runFunc
}

func (n nftPorts) argvListTables() []string { return []string{n.bin, "-j", "list", "tables"} }
func (n nftPorts) argvList() []string {
	return []string{n.bin, "-j", "list", "table", nftFamily, nftPortsTable}
}
func (n nftPorts) argvSetup() []string { return []string{n.bin, "-f", "-"} }

// argvAdd is the rule for one port. nft joins its arguments with spaces and
// reads them as its own language, so each value is one that cannot carry
// anything else: the port as strconv prints a number, the name as
// PortRuleName builds it (letters, digits and hyphens), in quotes.
func (n nftPorts) argvAdd(port int) []string {
	return []string{n.bin, "add", "rule", nftFamily, nftPortsTable, "input",
		"iifname", "!=", `"lo"`, "tcp", "dport", strconv.Itoa(port), "ct", "state", "new", "drop",
		"comment", `"` + PortRuleName(port) + `"`}
}

// argvDelete removes one rule of the input chain by its handle, a number.
func (n nftPorts) argvDelete(handle uint64) []string {
	return []string{n.bin, "delete", "rule", nftFamily, nftPortsTable, "input", "handle", strconv.FormatUint(handle, 10)}
}

func (n nftPorts) argvDeleteTable() []string {
	return []string{n.bin, "delete", "table", nftFamily, nftPortsTable}
}

// parsePortsTables says whether "nft -j list tables" names whitehat's ports
// table.
func parsePortsTables(out string) (bool, error) {
	objs, err := parseNftDoc(out)
	if err != nil {
		return false, err
	}
	for _, o := range objs {
		if o.Table != nil && o.Table.Family == nftFamily && o.Table.Name == nftPortsTable {
			return true, nil
		}
	}
	return false, nil
}

// portsView is whitehat's ports table as "nft -j list table inet
// whitehat_ports" shows it.
type portsView struct {
	input *nftChain
	rules []nftRule
}

func parsePortsTable(out string) (portsView, error) {
	objs, err := parseNftDoc(out)
	if err != nil {
		return portsView{}, err
	}
	var v portsView
	for _, o := range objs {
		switch {
		case o.Chain != nil && o.Chain.Family == nftFamily && o.Chain.Table == nftPortsTable && o.Chain.Name == "input":
			c := *o.Chain
			v.input = &c
		case o.Rule != nil && o.Rule.Family == nftFamily && o.Rule.Table == nftPortsTable:
			v.rules = append(v.rules, *o.Rule)
		}
	}
	return v, nil
}

// hooked says the input chain is a filter chain on the input hook, so its
// rules are reached.
func (v portsView) hooked() bool {
	return v.input != nil && v.input.Type == "filter" && v.input.Hook == "input"
}

// named is the rules of the input chain whose comment is the rule name of
// port. whitehat makes rules nowhere else, so a rule of that name in
// another chain of the table is not one of its own, and is left alone.
func (v portsView) named(port int) []nftRule {
	var out []nftRule
	for _, r := range v.rules {
		if r.Chain == "input" && r.Comment == PortRuleName(port) {
			out = append(out, r)
		}
	}
	return out
}

// closed says the port has a rule exactly as ClosePort makes it, where it
// is reached.
func (v portsView) closed(port int) bool {
	if !v.hooked() {
		return false
	}
	for _, r := range v.named(port) {
		if p, ok := nftPortRule(r); ok && p == port {
			return true
		}
	}
	return false
}

// ports is every port that is closed, sorted, each once.
func (v portsView) ports() []int {
	seen := map[int]bool{}
	var out []int
	for _, r := range v.rules {
		if p, ok := nftPortRule(r); ok && !seen[p] && v.closed(p) {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// nftPortRule reads one rule. It is true only for the rule ClosePort makes:
// in the input chain, named for its port, and exactly the four expressions
// iifname != "lo", tcp dport == <port>, ct state new, drop. nft 1.1.6
// prints "ct state new" as the operator "in" with "new"; "==" and ["new"]
// mean the same and are accepted too.
func nftPortRule(r nftRule) (int, bool) {
	port, ok := portOfName(r.Comment)
	if !ok || r.Chain != "input" || len(r.Expr) != 4 {
		return 0, false
	}
	var (
		iif  = nftMatchOf(r.Expr[0], "meta", "iifname")
		dpt  = nftMatchOf(r.Expr[1], "payload", "tcp dport")
		st   = nftMatchOf(r.Expr[2], "ct", "state")
		lo   string
		n    int
		drop map[string]json.RawMessage
	)
	if iif == nil || iif.Op != "!=" || json.Unmarshal(iif.Right, &lo) != nil || lo != "lo" {
		return 0, false
	}
	if dpt == nil || dpt.Op != "==" || json.Unmarshal(dpt.Right, &n) != nil || n != port {
		return 0, false
	}
	if st == nil || (st.Op != "in" && st.Op != "==") || !nftIsNew(st.Right) {
		return 0, false
	}
	if json.Unmarshal(r.Expr[3], &drop) != nil || len(drop) != 1 {
		return 0, false
	}
	if _, ok := drop["drop"]; !ok {
		return 0, false
	}
	return port, true
}

// nftAnyMatch is one "match" expression, with its left side kept whole.
type nftAnyMatch struct {
	Op    string          `json:"op"`
	Left  json.RawMessage `json:"left"`
	Right json.RawMessage `json:"right"`
}

// nftMatchOf reads raw as a match whose left side is exactly one thing of
// kind ("meta", "payload" or "ct") with that key ("iifname", "state"; for a
// payload "<protocol> <field>"). nil when it is anything else.
func nftMatchOf(raw json.RawMessage, kind, key string) *nftAnyMatch {
	var outer map[string]json.RawMessage
	if json.Unmarshal(raw, &outer) != nil || len(outer) != 1 || outer["match"] == nil {
		return nil
	}
	var m nftAnyMatch
	var left map[string]json.RawMessage
	if json.Unmarshal(outer["match"], &m) != nil || json.Unmarshal(m.Left, &left) != nil || len(left) != 1 || left[kind] == nil {
		return nil
	}
	var what struct {
		Key      string `json:"key"`
		Protocol string `json:"protocol"`
		Field    string `json:"field"`
	}
	if json.Unmarshal(left[kind], &what) != nil {
		return nil
	}
	got := what.Key
	if kind == "payload" {
		got = what.Protocol + " " + what.Field
	}
	if got != key {
		return nil
	}
	return &m
}

// nftIsNew says the right side of a "ct state" match is the state new alone.
func nftIsNew(raw json.RawMessage) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == "new"
	}
	var list []string
	return json.Unmarshal(raw, &list) == nil && len(list) == 1 && list[0] == "new"
}

// present says whether whitehat's ports table is there.
func (n nftPorts) present(ctx context.Context) (bool, error) {
	out, _, err := n.run(ctx, "", n.argvListTables()...)
	if err != nil {
		return false, err
	}
	return parsePortsTables(out)
}

func (n nftPorts) view(ctx context.Context) (portsView, error) {
	out, _, err := n.run(ctx, "", n.argvList()...)
	if err != nil {
		return portsView{}, err
	}
	return parsePortsTable(out)
}

// close makes the table and chain (nft leaves them when they are there),
// then adds the rule unless it is there exactly. A rule of that name that
// was changed is deleted first. The firewall is read back.
func (n nftPorts) close(ctx context.Context, port int) (bool, error) {
	if err := checkPort(port); err != nil {
		return false, err
	}
	if _, _, err := n.run(ctx, nftPortsSetup, n.argvSetup()...); err != nil {
		return false, fmt.Errorf("could not make whitehat's nftables table for closed ports: %w; nothing was changed", err)
	}
	v, err := n.view(ctx)
	if err != nil {
		return false, err
	}
	if !v.hooked() {
		return false, fmt.Errorf("whitehat's nftables table %q has no working chain \"input\", so a rule there would never be reached; nothing was added. As root, \"nft delete table %s %s\" removes the table, and whitehat makes it again", nftFamily+" "+nftPortsTable, nftFamily, nftPortsTable)
	}
	if v.closed(port) {
		return true, nil
	}
	for _, r := range v.named(port) {
		if r.Handle == 0 {
			continue
		}
		if _, _, err := n.run(ctx, "", n.argvDelete(r.Handle)...); err != nil {
			return false, fmt.Errorf("could not replace the changed rule %s: %w", PortRuleName(port), err)
		}
	}
	if _, _, err := n.run(ctx, "", n.argvAdd(port)...); err != nil {
		return false, fmt.Errorf("could not add the rule %s: %w; TCP port %d is not closed", PortRuleName(port), err, port)
	}
	// Believe the firewall, not the command's exit.
	after, err := n.view(ctx)
	if err != nil {
		return false, fmt.Errorf("the rule %s was added but the firewall could not be read back: %w", PortRuleName(port), err)
	}
	if !after.closed(port) {
		return false, fmt.Errorf("the command reported no error, but the firewall does not show the rule %s as whitehat makes it, so TCP port %d may still be open", PortRuleName(port), port)
	}
	return false, nil
}

// open deletes, by handle, every rule of whitehat's ports table named for
// port, then the table when nothing is left in it. The firewall is read back.
func (n nftPorts) open(ctx context.Context, port int) error {
	if err := checkPort(port); err != nil {
		return err
	}
	there, err := n.present(ctx)
	if err != nil || !there {
		return err
	}
	v, err := n.view(ctx)
	if err != nil {
		return err
	}
	rules := v.named(port)
	if len(rules) == 0 {
		return nil
	}
	for _, r := range rules {
		if r.Handle == 0 {
			continue
		}
		if _, _, err := n.run(ctx, "", n.argvDelete(r.Handle)...); err != nil {
			return fmt.Errorf("could not remove the rule %s: %w", PortRuleName(port), err)
		}
	}
	after, err := n.view(ctx)
	if err != nil {
		return fmt.Errorf("the rule %s was removed but the firewall could not be read back: %w", PortRuleName(port), err)
	}
	if len(after.named(port)) > 0 {
		return fmt.Errorf("the command reported no error, but the rule %s is still in the firewall", PortRuleName(port))
	}
	// Tidying up: an empty table closes nothing, so a failure here is not
	// one of the port, and is not reported.
	if len(after.rules) == 0 {
		n.run(ctx, "", n.argvDeleteTable()...)
	}
	return nil
}

// list is the ports closed now. No table is no ports.
func (n nftPorts) list(ctx context.Context) ([]int, error) {
	there, err := n.present(ctx)
	if err != nil || !there {
		return nil, err
	}
	v, err := n.view(ctx)
	if err != nil {
		return nil, err
	}
	return v.ports(), nil
}
