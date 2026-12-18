package contain

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// These tests run on every system: the Windows commands are read as text,
// and nftables is driven through the recording fake of unix_test.go with
// output that nft 1.1.6 printed for these very rules.

func TestPortRuleName(t *testing.T) {
	for _, p := range []int{1, 22, 80, 8080, 65535} {
		name := PortRuleName(p)
		if name != "whitehat-unused-tcp-"+strconv.Itoa(p) {
			t.Errorf("PortRuleName(%d) = %q", p, name)
		}
		if got, ok := portOfName(name); !ok || got != p {
			t.Errorf("portOfName(%q) = %d %v", name, got, ok)
		}
	}
	for _, name := range []string{
		"", "whitehat-unused-tcp-", "whitehat-unused-tcp-0", "whitehat-unused-tcp-080", "whitehat-unused-tcp-65536",
		"whitehat-unused-tcp-99999", "whitehat-unused-tcp-123456", "whitehat-unused-tcp--1", "whitehat-unused-tcp-+80",
		"whitehat-unused-tcp-80 ", " whitehat-unused-tcp-80", "whitehat-unused-tcp-80\n", "Whitehat-unused-tcp-80",
		"whitehat-unused-udp-80", "whitehat-contain-in-192-0-2-1", "whitehat-unused-tcp-8o",
	} {
		if p, ok := portOfName(name); ok {
			t.Errorf("portOfName(%q) = %d, true", name, p)
		}
	}
}

// A value that is not a port is refused before anything runs, on every system.
func TestPortRefusals(t *testing.T) {
	for _, p := range []int{0, -1, -80, 65536, 70000, 1 << 20} {
		if already, err := ClosePort(ctx, p); err == nil || already || !strings.Contains(err.Error(), "not a TCP port") {
			t.Errorf("ClosePort(%d): %v %v", p, already, err)
		}
		if err := OpenPort(ctx, p); err == nil || !strings.Contains(err.Error(), "not a TCP port") {
			t.Errorf("OpenPort(%d): %v", p, err)
		}
		r := newFakeRun()
		n := nftPorts{bin: nftBin, run: r.run}
		if _, err := n.close(ctx, p); err == nil {
			t.Errorf("nft close(%d) passed", p)
		}
		if err := n.open(ctx, p); err == nil {
			t.Errorf("nft open(%d) passed", p)
		}
		if len(r.calls) != 0 {
			t.Errorf("port %d: commands ran: %v", p, r.calls)
		}
	}
	if !strings.Contains(ErrPortsManual.Error(), "System Settings > General > Sharing") || !strings.Contains(ErrPortsManual.Error(), "nothing was changed") {
		t.Errorf("ErrPortsManual says %q", ErrPortsManual)
	}
}

// ---- Windows ----

// The port commands may hold only what they need. This fails when someone
// adds a cmdlet, lets a value into the text, or widens what a rule covers.
func TestPortScriptShapes(t *testing.T) {
	allowed := map[string][]string{
		"close": {"Format-WhitehatPortRule", "Get-NetFirewallAddressFilter", "Get-NetFirewallPortFilter", "Get-NetFirewallRule", "New-NetFirewallRule", "Read-WhitehatPortRule", "Remove-NetFirewallRule"},
		"open":  {"Format-WhitehatPortRule", "Get-NetFirewallAddressFilter", "Get-NetFirewallPortFilter", "Get-NetFirewallRule", "Read-WhitehatPortRule", "Remove-NetFirewallRule"},
		"list":  {"Format-WhitehatPortRule", "Get-NetFirewallAddressFilter", "Get-NetFirewallPortFilter", "Get-NetFirewallRule"},
	}
	if len(portScripts) != len(allowed) {
		t.Fatalf("the package has %d port commands; this test knows %d", len(portScripts), len(allowed))
	}
	cmdlet := regexp.MustCompile(`\b[A-Z][A-Za-z]+-[A-Z][A-Za-z]+\b`)
	// Interpolation, sub-expressions, other programs, redirection, anything
	// that runs text, and every way of making a rule wider than one port.
	forbidden := regexp.MustCompile("(?i)" + `"|` + "`" + `|&|\$\(|;|>|<|%|\b(iex|cmd|netsh|sc|reg|powershell|pwsh|schtasks|wmic)\b|Invoke-|Expression|ScriptBlock|EncodedCommand|Add-Type|Start-|Stop-|Set-|Disable-|Enable-|Import-|-All\b|-PassThru|-PolicyStore|-DisplayGroup|-Program|-Service|-RemoteAddress|-RemotePort|-LocalAddress|-InterfaceType|-Action (?-i:[^B])|-Direction (?-i:[^I])|-Protocol (?-i:[^T])|-Profile (?-i:[^A])|-Group \$|-LocalPort (?-i:[^$])`)
	envVar := regexp.MustCompile(`\$env:[A-Za-z_]+`)
	for name, s := range portScripts {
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
			if v != "$env:"+envPort || name == "list" {
				t.Errorf("%s reads %s", name, v)
			}
		}
		if !strings.HasPrefix(s, "$ErrorActionPreference = 'Stop'\n") || !strings.HasSuffix(s, "\n'done'") {
			t.Errorf("%s must stop at the first error and say when it finished", name)
		}
		// Only the rule of the one name is ever removed or made.
		if strings.Count(s, "Remove-NetFirewallRule") != strings.Count(s, "Remove-NetFirewallRule -Name $name }") {
			t.Errorf("%s removes something other than the rule named $name", name)
		}
		if strings.Count(s, "Get-NetFirewallRule -Name ") != strings.Count(s, "Get-NetFirewallRule -Name $name }")+strings.Count(s, "Get-NetFirewallRule -Name 'whitehat-unused-tcp-*')") {
			t.Errorf("%s reads rules other than whitehat's port rules", name)
		}
	}
	// The port is read once, checked, and only then made into a name.
	head := "$port = $env:" + envPort + "\nif ($port -cnotmatch '^[1-9][0-9]{0,4}\\z' -or [int]$port -gt 65535) { throw 'refused: not a TCP port' }\n$name = 'whitehat-unused-tcp-' + $port\n"
	for _, s := range []string{psPortClose, psPortOpen} {
		if !strings.Contains(s, head) || strings.Count(s, "$name =") != 1 || strings.Count(s, "$port =") != 1 {
			t.Errorf("the port must be checked before the name is made from it:\n%s", s)
		}
	}
	if strings.Contains(psPortList, "New-") || strings.Contains(psPortList, "Remove-") || strings.Contains(psPortList, "$env:") {
		t.Error("the reading command must change nothing and take no value")
	}
	if strings.Count(psPortClose, "New-NetFirewallRule") != 1 ||
		!strings.Contains(psPortClose, "New-NetFirewallRule -Name $name -DisplayName ('whitehat: incoming TCP port ' + $port + ' closed (nobody used it)') -Group '"+portGroup+"' -Direction Inbound -Protocol TCP -LocalPort $port -Action Block -Profile Any -Enabled True\n") {
		t.Error("the close command must make exactly one inbound TCP block rule for the one port")
	}
	if strings.Contains(psPortOpen, "New-") {
		t.Error("the open command must make nothing")
	}
	// What the script counts as whitehat's rule is what Go counts as one.
	if !strings.Contains(psPortClose, "$want = ('rule', $name, 'True', 'Block', 'Inbound', 'Any', 'TCP', $port, 'Any') -join '|'\n") {
		t.Error("the close command's idea of whitehat's rule differs from portLine")
	}
	if portLine(445) != "rule|whitehat-unused-tcp-445|True|Block|Inbound|Any|TCP|445|Any" {
		t.Errorf("portLine %q", portLine(445))
	}
	// The containment commands do not see the port rules, nor the other way.
	if portGroup == Group || strings.Contains(psPortList, Group) {
		t.Error("the port rules must stay out of the containment group")
	}
}

func TestPortAnswers(t *testing.T) {
	good := portLine(8080)
	changed := strings.Replace(good, "|True|Block|", "|False|Block|", 1)
	for _, c := range []struct {
		out     string
		already bool
		err     string
	}{
		{"before|none\nafter|" + good + "\ndone\n", false, ""},
		{"before|" + good + "\nafter|" + good + "\ndone\n", true, ""},
		{"before|" + changed + "\nafter|" + good + "\ndone\n", false, ""},
		{"before|none\nafter|none\ndone\n", false, "does not show the rule"},
		{"before|none\nafter|" + changed + "\ndone\n", false, "does not show the rule"},
		{"before|none\nafter|" + portLine(8081) + "\ndone\n", false, "does not show the rule"},
		{"before|none\nafter|" + good + "\n", false, "cut short"},
		{"after|" + good + "\ndone\n", false, "could not be read"},
		{"done", false, "could not be read"},
	} {
		already, err := portClosed(c.out, 8080)
		if already != c.already || (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("portClosed(%q) = %v %v; want %v %q", c.out, already, err, c.already, c.err)
		}
	}
	for _, c := range []struct{ out, err string }{
		{"after|none\ndone", ""},
		{"after|" + good + "\ndone", "still in the firewall"},
		{"after|" + changed + "\ndone", "still in the firewall"},
		{"after|none\n", "cut short"},
		{"done", "could not be read"},
	} {
		err := portOpened(c.out, 8080)
		if (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("portOpened(%q) = %v; want %q", c.out, err, c.err)
		}
	}

	list := strings.Join([]string{
		portLine(8080),
		portLine(445),
		portLine(445), // twice is once
		strings.Replace(portLine(22), "|True|", "|False|", 1),                 // disabled
		strings.Replace(portLine(23), "|Block|", "|Allow|", 1),                // allows
		strings.Replace(portLine(24), "|Any|TCP|", "|Private|TCP|", 1),        // one profile only
		strings.Replace(portLine(25), "|TCP|25|", "|UDP|25|", 1),              // not TCP
		strings.Replace(portLine(26), "|TCP|26|", "|TCP|27|", 1),              // another port
		strings.TrimSuffix(portLine(28), "|Any") + "|LocalSubnet",             // not from everywhere
		"rule|whitehat-unused-tcp-080|True|Block|Inbound|Any|TCP|080|Any",     // not a name of whitehat's
		"rule|whitehat-unused-tcp-99999|True|Block|Inbound|Any|TCP|99999|Any", // not a port
		"rule|other|True|Block|Inbound|Any|TCP|80|Any",
		"something else",
		"done",
	}, "\r\n")
	ports, err := parsePortList(list)
	if err != nil || fmt.Sprint(ports) != "[445 8080]" {
		t.Fatalf("parsePortList = %v %v", ports, err)
	}
	if ports, err := parsePortList("done"); err != nil || len(ports) != 0 {
		t.Fatalf("empty list = %v %v", ports, err)
	}
	if _, err := parsePortList(portLine(80)); err == nil {
		t.Fatal("an answer cut short passed")
	}
}

// ---- nftables ----

const (
	portsMeta   = `{"metainfo": {"version": "1.1.6", "release_name": "Commodore Bullmoose #7", "json_schema_version": 1}}`
	portsTable  = `{"table": {"family": "inet", "name": "whitehat_ports", "handle": 1}}`
	portsChain  = `{"chain": {"family": "inet", "table": "whitehat_ports", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": -5, "policy": "accept"}}`
	portsRuleAt = `{"rule": {"family": "inet", "table": "whitehat_ports", "chain": "input", "handle": %d, "comment": "whitehat-unused-tcp-%d", "expr": [{"match": {"op": "!=", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": %d}}, {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}}, {"drop": null}]}}`

	cmdPortsTables = nftBin + " -j list tables"
	cmdPortsTable  = nftBin + " -j list table inet whitehat_ports"
)

// portsRule is the rule as nft 1.1.6 printed it for "nft add rule inet
// whitehat_ports input iifname != "lo" tcp dport <port> ct state new drop
// comment "whitehat-unused-tcp-<port>"".
func portsRule(port, handle int) string { return fmt.Sprintf(portsRuleAt, handle, port, port) }

func portsTableJSON(objs ...string) string {
	return `{"nftables": [` + strings.Join(append([]string{portsMeta, portsTable, portsChain}, objs...), ", ") + `]}`
}

var (
	portsTablesWith    = `{"nftables": [` + portsMeta + `, {"table": {"family": "inet", "name": "whitehat_contain", "handle": 3}}, ` + portsTable + `]}`
	portsTablesWithout = `{"nftables": [` + portsMeta + `, {"table": {"family": "inet", "name": "whitehat_contain", "handle": 3}}, {"table": {"family": "ip", "name": "whitehat_ports", "handle": 4}}]}`
)

func TestNftPortsArgv(t *testing.T) {
	n := nftPorts{bin: nftBin}
	for _, c := range []struct {
		got  []string
		want string
	}{
		{n.argvListTables(), `["/usr/sbin/nft" "-j" "list" "tables"]`},
		{n.argvList(), `["/usr/sbin/nft" "-j" "list" "table" "inet" "whitehat_ports"]`},
		{n.argvSetup(), `["/usr/sbin/nft" "-f" "-"]`},
		{n.argvAdd(8080), `["/usr/sbin/nft" "add" "rule" "inet" "whitehat_ports" "input" "iifname" "!=" "\"lo\"" "tcp" "dport" "8080" "ct" "state" "new" "drop" "comment" "\"whitehat-unused-tcp-8080\""]`},
		{n.argvDelete(4), `["/usr/sbin/nft" "delete" "rule" "inet" "whitehat_ports" "input" "handle" "4"]`},
		{n.argvDeleteTable(), `["/usr/sbin/nft" "delete" "table" "inet" "whitehat_ports"]`},
	} {
		if got := fmt.Sprintf("%q", c.got); got != c.want {
			t.Errorf("argv %s, want %s", got, c.want)
		}
	}
	if nftPortsSetup != "table inet whitehat_ports {\n\tchain input {\n\t\ttype filter hook input priority -5; policy accept;\n\t}\n}\n" {
		t.Errorf("setup text %q", nftPortsSetup)
	}
	if nftPortsTable == nftTable {
		t.Error("the ports table must not be the containment table")
	}
}

func TestNftPortsParse(t *testing.T) {
	v, err := parsePortsTable(portsTableJSON(portsRule(8080, 4), portsRule(22, 5)))
	if err != nil {
		t.Fatal(err)
	}
	if !v.hooked() || fmt.Sprint(v.ports()) != "[22 8080]" || !v.closed(22) || v.closed(80) {
		t.Fatalf("view %+v ports %v", v, v.ports())
	}

	// Rules that are not exactly whitehat's close nothing.
	r := portsRule(8080, 4)
	for name, changed := range map[string]string{
		"accept":         strings.Replace(r, `{"drop": null}`, `{"accept": null}`, 1),
		"counter":        strings.Replace(r, `{"drop": null}`, `{"counter": {"packets": 0, "bytes": 0}}, {"drop": null}`, 1),
		"no loopback":    strings.Replace(r, `{"match": {"op": "!=", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}, `, ``, 1),
		"loopback only":  strings.Replace(r, `"op": "!=", "left": {"meta"`, `"op": "==", "left": {"meta"`, 1),
		"other iface":    strings.Replace(r, `"right": "lo"`, `"right": "eth0"`, 1),
		"oifname":        strings.Replace(r, `"key": "iifname"`, `"key": "oifname"`, 1),
		"other port":     strings.Replace(r, `"right": 8080`, `"right": 8081`, 1),
		"port range":     strings.Replace(r, `"right": 8080`, `"right": {"range": [8080, 8090]}`, 1),
		"port set":       strings.Replace(r, `"right": 8080`, `"right": {"set": [8080, 22]}`, 1),
		"udp":            strings.Replace(r, `"protocol": "tcp"`, `"protocol": "udp"`, 1),
		"sport":          strings.Replace(r, `"field": "dport"`, `"field": "sport"`, 1),
		"not equal":      strings.Replace(r, `"op": "==", "left": {"payload"`, `"op": "!=", "left": {"payload"`, 1),
		"established":    strings.Replace(r, `"right": "new"`, `"right": "established"`, 1),
		"two states":     strings.Replace(r, `"right": "new"`, `"right": ["new", "established"]`, 1),
		"other chain":    strings.Replace(r, `"chain": "input"`, `"chain": "forward"`, 1),
		"other comment":  strings.Replace(r, `"comment": "whitehat-unused-tcp-8080"`, `"comment": "whitehat-unused-tcp-8081"`, 1),
		"no comment":     strings.Replace(r, `"comment": "whitehat-unused-tcp-8080", `, ``, 1),
		"padded comment": strings.Replace(r, `"comment": "whitehat-unused-tcp-8080"`, `"comment": "whitehat-unused-tcp-08080"`, 1),
		"other table":    strings.Replace(r, `"table": "whitehat_ports"`, `"table": "filter"`, 1),
		"two keys":       strings.Replace(r, `{"drop": null}`, `{"drop": null, "accept": null}`, 1),
	} {
		v, err := parsePortsTable(portsTableJSON(changed, portsRule(22, 5)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if v.closed(8080) || fmt.Sprint(v.ports()) != "[22]" {
			t.Errorf("%s: a changed rule passed for a closed port: %v", name, v.ports())
		}
	}
	// The same rule as other nft versions may print "ct state new".
	for name, same := range map[string]string{
		"equal":   strings.Replace(r, `"op": "in", "left": {"ct"`, `"op": "==", "left": {"ct"`, 1),
		"in list": strings.Replace(r, `"right": "new"`, `"right": ["new"]`, 1),
	} {
		if v, _ := parsePortsTable(portsTableJSON(same)); !v.closed(8080) {
			t.Errorf("%s: whitehat's rule was not recognised", name)
		}
	}
	// A chain that is not hooked in reaches no rule.
	unhooked := strings.Replace(portsTableJSON(r), `"type": "filter", "hook": "input", `, ``, 1)
	if v, _ := parsePortsTable(unhooked); v.hooked() || v.closed(8080) || len(v.ports()) != 0 {
		t.Errorf("unhooked chain: %+v", v)
	}
	if v, _ := parsePortsTable(`{"nftables": [` + portsMeta + `, ` + portsTable + `, ` + r + `]}`); v.hooked() || len(v.ports()) != 0 {
		t.Errorf("no chain: %+v", v)
	}

	if there, err := parsePortsTables(portsTablesWith); err != nil || !there {
		t.Errorf("tables with: %v %v", there, err)
	}
	if there, err := parsePortsTables(portsTablesWithout); err != nil || there {
		t.Errorf("tables without (an \"ip whitehat_ports\" is not whitehat's): %v %v", there, err)
	}
	if _, err := parsePortsTables("Error: JSON support not compiled-in"); err == nil {
		t.Error("an answer that is not JSON passed")
	}
}

func TestNftPortsClose(t *testing.T) {
	add := nftBin + ` add rule inet whitehat_ports input iifname != "lo" tcp dport 8080 ct state new drop comment "whitehat-unused-tcp-8080"`

	// Not there yet: made, then read back.
	r := newFakeRun()
	r.say(cmdPortsTable, portsTableJSON(portsRule(22, 5)), portsTableJSON(portsRule(22, 5), portsRule(8080, 6)))
	n := nftPorts{bin: nftBin, run: r.run}
	already, err := n.close(ctx, 8080)
	if err != nil || already {
		t.Fatalf("close: %v %v", already, err)
	}
	wantCalls(t, r.calls, nftBin+" -f -", cmdPortsTable, add, cmdPortsTable)
	if r.stdins[0] != nftPortsSetup || len(r.stdins) != 1 {
		t.Fatalf("standard input %q", r.stdins)
	}

	// There already: nothing added.
	r = newFakeRun()
	r.say(cmdPortsTable, portsTableJSON(portsRule(8080, 6)))
	n = nftPorts{bin: nftBin, run: r.run}
	if already, err := n.close(ctx, 8080); err != nil || !already {
		t.Fatalf("close again: %v %v", already, err)
	}
	wantCalls(t, r.calls, nftBin+" -f -", cmdPortsTable)

	// There but changed: replaced.
	r = newFakeRun()
	changed := strings.Replace(portsRule(8080, 6), `{"drop": null}`, `{"accept": null}`, 1)
	r.say(cmdPortsTable, portsTableJSON(changed), portsTableJSON(portsRule(8080, 7)))
	n = nftPorts{bin: nftBin, run: r.run}
	if already, err := n.close(ctx, 8080); err != nil || already {
		t.Fatalf("close changed: %v %v", already, err)
	}
	wantCalls(t, r.calls, nftBin+" -f -", cmdPortsTable, nftBin+" delete rule inet whitehat_ports input handle 6", add, cmdPortsTable)

	// The command said nothing wrong, but the rule is not there.
	r = newFakeRun()
	r.say(cmdPortsTable, portsTableJSON())
	n = nftPorts{bin: nftBin, run: r.run}
	if _, err := n.close(ctx, 8080); err == nil || !strings.Contains(err.Error(), "may still be open") {
		t.Fatalf("missing rule passed: %v", err)
	}

	// A chain that is not hooked in: nothing added.
	r = newFakeRun()
	r.say(cmdPortsTable, strings.Replace(portsTableJSON(), `"type": "filter", "hook": "input", `, ``, 1))
	n = nftPorts{bin: nftBin, run: r.run}
	if _, err := n.close(ctx, 8080); err == nil || !strings.Contains(err.Error(), "nothing was added") {
		t.Fatalf("unhooked chain: %v", err)
	}
	wantCalls(t, r.calls, nftBin+" -f -", cmdPortsTable)

	// The table cannot be made: nothing else runs.
	r = newFakeRun()
	r.fail[nftBin+" -f -"] = true
	n = nftPorts{bin: nftBin, run: r.run}
	if _, err := n.close(ctx, 8080); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("setup failure: %v", err)
	}
	wantCalls(t, r.calls, nftBin+" -f -")

	// The rule cannot be added.
	r = newFakeRun()
	r.say(cmdPortsTable, portsTableJSON())
	r.fail[add] = true
	n = nftPorts{bin: nftBin, run: r.run}
	if _, err := n.close(ctx, 8080); err == nil || !strings.Contains(err.Error(), "is not closed") {
		t.Fatalf("add failure: %v", err)
	}
}

func TestNftPortsOpenAndList(t *testing.T) {
	// No table: nothing to remove, nothing closed.
	r := newFakeRun()
	r.say(cmdPortsTables, portsTablesWithout)
	n := nftPorts{bin: nftBin, run: r.run}
	if err := n.open(ctx, 8080); err != nil {
		t.Fatal(err)
	}
	if ports, err := n.list(ctx); err != nil || len(ports) != 0 {
		t.Fatalf("list: %v %v", ports, err)
	}
	wantCalls(t, r.calls, cmdPortsTables, cmdPortsTables)

	// Two ports closed: one opened, the table stays for the other.
	r = newFakeRun()
	r.say(cmdPortsTables, portsTablesWith)
	r.say(cmdPortsTable, portsTableJSON(portsRule(8080, 4), portsRule(22, 5)), portsTableJSON(portsRule(22, 5)))
	n = nftPorts{bin: nftBin, run: r.run}
	if err := n.open(ctx, 8080); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, r.calls, cmdPortsTables, cmdPortsTable, nftBin+" delete rule inet whitehat_ports input handle 4", cmdPortsTable)
	r.calls = nil
	if ports, err := n.list(ctx); err != nil || fmt.Sprint(ports) != "[22]" {
		t.Fatalf("list: %v %v", ports, err)
	}

	// The last one: the table goes too.
	r = newFakeRun()
	r.say(cmdPortsTables, portsTablesWith)
	r.say(cmdPortsTable, portsTableJSON(portsRule(22, 5)), portsTableJSON())
	n = nftPorts{bin: nftBin, run: r.run}
	if err := n.open(ctx, 22); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, r.calls, cmdPortsTables, cmdPortsTable, nftBin+" delete rule inet whitehat_ports input handle 5", cmdPortsTable, nftBin+" delete table inet whitehat_ports")

	// Two rules of the one name (a changed one beside it): both go.
	r = newFakeRun()
	r.say(cmdPortsTables, portsTablesWith)
	changed := strings.Replace(portsRule(22, 6), `{"drop": null}`, `{"accept": null}`, 1)
	r.say(cmdPortsTable, portsTableJSON(portsRule(22, 5), changed), portsTableJSON())
	n = nftPorts{bin: nftBin, run: r.run}
	if err := n.open(ctx, 22); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, r.calls, cmdPortsTables, cmdPortsTable,
		nftBin+" delete rule inet whitehat_ports input handle 5", nftBin+" delete rule inet whitehat_ports input handle 6",
		cmdPortsTable, nftBin+" delete table inet whitehat_ports")

	// A port with no rule: nothing removed, the table left.
	r = newFakeRun()
	r.say(cmdPortsTables, portsTablesWith)
	r.say(cmdPortsTable, portsTableJSON(portsRule(22, 5)))
	n = nftPorts{bin: nftBin, run: r.run}
	if err := n.open(ctx, 8080); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, r.calls, cmdPortsTables, cmdPortsTable)

	// The command said nothing wrong, but the rule is still there.
	r = newFakeRun()
	r.say(cmdPortsTables, portsTablesWith)
	r.say(cmdPortsTable, portsTableJSON(portsRule(22, 5)))
	n = nftPorts{bin: nftBin, run: r.run}
	if err := n.open(ctx, 22); err == nil || !strings.Contains(err.Error(), "still in the firewall") {
		t.Fatalf("rule left: %v", err)
	}

	// A rule of that name in a chain whitehat did not make is left alone.
	r = newFakeRun()
	r.say(cmdPortsTables, portsTablesWith)
	foreign := strings.Replace(portsRule(22, 9), `"chain": "input"`, `"chain": "forward"`, 1)
	r.say(cmdPortsTable, portsTableJSON(foreign))
	n = nftPorts{bin: nftBin, run: r.run}
	if err := n.open(ctx, 22); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, r.calls, cmdPortsTables, cmdPortsTable)

	// A listing that fails is an error, not "nothing closed".
	r = newFakeRun()
	r.fail[cmdPortsTables] = true
	n = nftPorts{bin: nftBin, run: r.run}
	if _, err := n.list(ctx); err == nil {
		t.Fatal("a failed listing passed")
	}
}
