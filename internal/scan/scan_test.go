package scan

import (
	"net"
	"reflect"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

func nets(t *testing.T, cidrs ...string) []*net.IPNet {
	t.Helper()
	var out []*net.IPNet
	for _, c := range cidrs {
		ip, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, &net.IPNet{IP: ip, Mask: n.Mask})
	}
	return out
}

func snapWith(host string, addrs ...string) *snapshot.Snapshot {
	var rows []map[string]string
	for _, a := range addrs {
		rows = append(rows, map[string]string{"address": a})
	}
	return &snapshot.Snapshot{Host: host, Tables: map[string]snapshot.Table{"interface_addresses": {Rows: rows}}}
}

// Only addresses a charter host reported as its own, on a network this
// machine shares, are ever scanned.
func TestPlan(t *testing.T) {
	c, err := charter.Parse("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| desk1 | windows | high |\n| nuc1 | windows | critical |\n| pve | proxmox | critical |\n")
	if err != nil {
		t.Fatal(err)
	}
	snaps := map[string]*snapshot.Snapshot{
		"desk1": snapWith("desk1", "192.168.1.25", "100.64.0.31", "127.0.0.1"),
		"nuc1": snapWith("nuc1", "192.168.1.27", "100.64.0.32", "172.17.0.1", "172.30.5.1", "8.8.8.8", "169.254.3.4", "fe80::1", "127.0.0.1",
			"192.168.1.27 -oN /tmp/x", "192.168.1.27"),
		"stranger": snapWith("stranger", "192.168.1.99"), // not in the charter
	}
	local := nets(t, "192.168.1.25/24", "100.64.0.31/32", "172.17.0.1/16", "127.0.0.1/8")
	targets, skipped := Plan(c, snaps, local, "")
	var got []string
	for _, x := range targets {
		got = append(got, x.Host+" "+x.Address+" "+x.Scope)
	}
	want := []string{"nuc1 100.64.0.32 tailnet", "nuc1 192.168.1.27 lan"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("targets = %v, want %v", got, want)
	}
	all := strings.Join(skipped, "\n")
	for _, s := range []string{"nuc1 8.8.8.8: a public address", "nuc1 172.30.5.1: not on a network", "desk1: its addresses", "pve: no snapshot"} {
		if !strings.Contains(all, s) {
			t.Errorf("skipped misses %q:\n%s", s, all)
		}
	}
	// Without a tailnet address of its own, this machine does not scan tailnet addresses.
	targets, _ = Plan(c, snaps, nets(t, "192.168.1.25/24"), "nuc1")
	if len(targets) != 1 || targets[0].Address != "192.168.1.27" {
		t.Errorf("targets without tailnet = %v", targets)
	}
}

// The compiled-in arguments must never gain a script, version or UDP option.
func TestArgsAreFixed(t *testing.T) {
	for _, a := range Args() {
		for _, bad := range []string{"--script", "-sC", "-sV", "-sU", "-A", "-O", "-iL", "--data", "-oN", "-oG", "-oA"} {
			if a == bad || strings.HasPrefix(a, bad+"=") {
				t.Errorf("argument %q is not allowed", a)
			}
		}
	}
}

const sample = `<?xml version="1.0"?><nmaprun>
<host><address addr="192.168.1.9" addrtype="ipv4"/><ports><port protocol="tcp" portid="23"><state state="open"/></port></ports></host>
<host><address addr="192.168.1.27" addrtype="ipv4"/><ports>
<extraports state="filtered" count="990"/><extraports state="closed" count="6"/>
<port protocol="tcp" portid="445"><state state="open"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh&#10;## injected"/></port>
<port protocol="tcp" portid="80"><state state="closed"/></port>
<port protocol="tcp" portid="81"><state state="filtered"/></port>
<port protocol="udp" portid="53"><state state="open"/></port>
<port protocol="tcp" portid="99999"><state state="open"/></port>
</ports></host></nmaprun>`

func TestParseXML(t *testing.T) {
	x := Target{Host: "nuc1", Address: "192.168.1.27"}
	if err := ParseXML([]byte(sample), &x); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(x.Open, []int{22, 445}) || x.Closed != 7 || x.Filtered != 991 {
		t.Errorf("open %v closed %d filtered %d", x.Open, x.Closed, x.Filtered)
	}
	y := Target{Address: "10.0.0.1"}
	if err := ParseXML([]byte(sample), &y); err == nil {
		t.Error("a result for another address was accepted")
	}
}

// A phone read over a cable has a snapshot, but no addresses in it: the
// charter's address is used for it too.
func TestPlanAdbPhone(t *testing.T) {
	c, err := charter.Parse("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality | collector | address |\n|---|---|---|---|---|\n" +
		"| phone1 | android | medium | adb | 192.168.1.60 |\n| phone2 | android | medium | adb | |\n")
	if err != nil {
		t.Fatal(err)
	}
	snaps := map[string]*snapshot.Snapshot{"phone1": {Host: "phone1", Platform: "android", Tables: map[string]snapshot.Table{}}}
	targets, skipped := Plan(c, snaps, nets(t, "192.168.1.25/24"), "")
	if len(targets) != 1 || targets[0].Host != "phone1" || targets[0].Address != "192.168.1.60" {
		t.Errorf("targets = %+v", targets)
	}
	if all := strings.Join(skipped, "\n"); !strings.Contains(all, "phone2: a phone does not report its address") {
		t.Errorf("skipped:\n%s", all)
	}
}

// A phone cannot report its addresses, so the one the owner wrote in the
// charter is used, under the same limits as any other address.
func TestPlanPhones(t *testing.T) {
	c, err := charter.Parse("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality | address |\n|---|---|---|---|\n" +
		"| phone1 | android | medium | 192.168.1.60 |\n| phone2 | ios | medium | 10.9.9.9 |\n| phone3 | ios | medium | |\n| tablet1 | android | low | 100.64.0.40 |\n")
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := c.Host("phone1"); h.Collector != "none" || !h.ScanOnly() {
		t.Fatalf("phone1 = %+v", h)
	}
	targets, skipped := Plan(c, nil, nets(t, "192.168.1.25/24"), "")
	if len(targets) != 1 || targets[0].Host != "phone1" || targets[0].Address != "192.168.1.60" || targets[0].Scope != "lan" {
		t.Errorf("targets = %+v", targets)
	}
	all := strings.Join(skipped, "\n")
	for _, s := range []string{"phone2 10.9.9.9: not on a network", "phone3: it has no collector and the charter gives no address", "tablet1 100.64.0.40: this machine is not on the tailnet"} {
		if !strings.Contains(all, s) {
			t.Errorf("skipped misses %q:\n%s", s, all)
		}
	}
	for _, bad := range []string{
		"| p | android | low | 8.8.8.8 |",             // public
		"| p | ios | low | 192.168.1.60 -oN /tmp/x |", // not an address
		"| p | windows | low | 192.168.1.60 |",        // has a collector, reports its own
	} {
		if _, err := charter.Parse("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality | address |\n|---|---|---|---|\n" + bad + "\n"); err == nil {
			t.Errorf("charter accepted %s", bad)
		}
	}
	if _, err := charter.Parse("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality | collector |\n|---|---|---|---|\n| p | ios | low | osquery |\n"); err == nil {
		t.Error("charter accepted a collector on a phone")
	}
}
