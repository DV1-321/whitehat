package assess

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

func firewallFindings(t *testing.T, host string, change func(s *snapshot.Snapshot)) map[string]Finding {
	t.Helper()
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	if err != nil {
		t.Fatal(err)
	}
	change(snaps[host])
	out := map[string]Finding{}
	for _, f := range Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now}).Findings {
		if f.Category == "firewall" {
			out[f.Key] = f
		}
	}
	return out
}

const fwKey = `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`
const fwPolicy = `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\`

func profileRows(public string) []map[string]string {
	return []map[string]string{
		{"key": fwKey + "DomainProfile", "name": "EnableFirewall", "data": "1"},
		{"key": fwKey + "StandardProfile", "name": "EnableFirewall", "data": "1"},
		{"key": fwKey + "PublicProfile", "name": "EnableFirewall", "data": public},
	}
}

func TestWindowsFirewall(t *testing.T) {
	if got := firewallFindings(t, "winbox", func(*snapshot.Snapshot) {}); len(got) != 0 {
		t.Errorf("a snapshot without firewall tables must not be judged: %v", got)
	}
	if got := firewallFindings(t, "winbox", func(s *snapshot.Snapshot) { setRows(s, "firewall_profiles", profileRows("1")) }); len(got) != 0 {
		t.Errorf("a firewall that is on everywhere was reported: %v", got)
	}
	got := firewallFindings(t, "winbox", func(s *snapshot.Snapshot) { setRows(s, "firewall_profiles", profileRows("0")) })
	if f, ok := got["firewall/winbox"]; !ok || f.Severity == "low" || f.Severity == "info" {
		t.Errorf("Public profile off: %+v", got)
	}
	// Group Policy wins over the local setting.
	got = firewallFindings(t, "winbox", func(s *snapshot.Snapshot) {
		setRows(s, "firewall_profiles", append(profileRows("1"), map[string]string{"key": fwPolicy + "PublicProfile", "name": "EnableFirewall", "data": "0"}))
	})
	if _, ok := got["firewall/winbox"]; !ok {
		t.Error("a policy that turns the firewall off was not reported")
	}
	// Default-allow counts as open.
	got = firewallFindings(t, "winbox", func(s *snapshot.Snapshot) {
		setRows(s, "firewall_profiles", append(profileRows("1"), map[string]string{"key": fwKey + "StandardProfile", "name": "DefaultInboundAction", "data": "1"}))
	})
	if _, ok := got["firewall/winbox"]; !ok {
		t.Error("default-allow was not reported")
	}
}

func TestLinuxFirewall(t *testing.T) {
	const id = "firewall/pvebox"
	if got := firewallFindings(t, "pvebox", func(*snapshot.Snapshot) {}); len(got) != 0 {
		t.Errorf("a snapshot without the iptables table must not be judged: %v", got)
	}
	if got := firewallFindings(t, "pvebox", func(s *snapshot.Snapshot) { setRows(s, "iptables", nil) }); got[id].Key == "" {
		t.Error("no rules and no firewall service should be reported")
	}
	if got := firewallFindings(t, "pvebox", func(s *snapshot.Snapshot) {
		setRows(s, "iptables", []map[string]string{{"chain": "INPUT", "policy": "DROP", "target": "ACCEPT"}})
	}); len(got) != 0 {
		t.Errorf("default-deny was reported: %v", got)
	}
	if got := firewallFindings(t, "pvebox", func(s *snapshot.Snapshot) {
		setRows(s, "iptables", []map[string]string{{"chain": "INPUT", "policy": "ACCEPT", "target": "ACCEPT"}})
	}); got[id].Key == "" {
		t.Error("accept-everything should be reported")
	}
	// One blocked address, as whitehat's own block of an address writes it,
	// is not a firewall: every port is still open to everyone else.
	if got := firewallFindings(t, "pvebox", func(s *snapshot.Snapshot) {
		setRows(s, "iptables", []map[string]string{{"chain": "INPUT", "policy": "ACCEPT", "target": "DROP", "src_ip": "203.0.113.9", "src_mask": "255.255.255.255"}})
	}); got[id].Key == "" || !strings.Contains(got[id].Detail, "single addresses, ports or kinds of traffic") {
		t.Errorf("one blocked address passed as a firewall: %+v", got[id])
	}
	if got := firewallFindings(t, "pvebox", func(s *snapshot.Snapshot) {
		setRows(s, "iptables", []map[string]string{{"chain": "INPUT", "policy": "ACCEPT", "target": "REJECT", "src_ip": "0.0.0.0", "src_mask": "0.0.0.0", "dst_port": "23"}})
	}); got[id].Key == "" {
		t.Error("one refused port passed as a firewall")
	}
	// A last rule that refuses whatever reached it is one.
	if got := firewallFindings(t, "pvebox", func(s *snapshot.Snapshot) {
		setRows(s, "iptables", []map[string]string{{"chain": "INPUT", "policy": "ACCEPT", "target": "DROP", "src_ip": "0.0.0.0", "src_mask": "0.0.0.0"}})
	}); len(got) != 0 {
		t.Errorf("a rule that refuses everything was reported: %v", got)
	}
	// nftables active: the rules cannot be read, so nothing is claimed.
	if got := firewallFindings(t, "pvebox", func(s *snapshot.Snapshot) {
		setRows(s, "iptables", nil)
		setRows(s, "services", append(s.Rows("services"), map[string]string{"id": "nftables.service", "active_state": "active"}))
	}); len(got) != 0 {
		t.Errorf("an unreadable nftables firewall was reported as missing: %v", got)
	}
	// nftables loaded in the kernel and no rule of the older kind, as in a
	// container whose rules were set with nft: not checked, and said so.
	nft := func(s *snapshot.Snapshot) {
		setRows(s, "kernel_modules", []map[string]string{{"name": "nf_tables", "status": "Live"}})
	}
	r := runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) {
		setRows(latest["pvebox"], "iptables", nil)
		nft(latest["pvebox"])
	})
	if c := checkOf(t, r, "pvebox", "firewall"); c.Status != "skip" || !strings.Contains(c.Note, "not checked") {
		t.Errorf("nftables loaded and no iptables rule: %s (%s)", c.Status, c.Note)
	}
	if got := firewallFindings(t, "pvebox", func(s *snapshot.Snapshot) { setRows(s, "iptables", nil); nft(s) }); len(got) != 0 {
		t.Errorf("a firewall that cannot be read was reported as missing: %v", got)
	}
	// With rules of the older kind that let everything in, it is still said.
	if got := firewallFindings(t, "pvebox", func(s *snapshot.Snapshot) {
		setRows(s, "iptables", []map[string]string{{"chain": "INPUT", "policy": "ACCEPT"}})
		nft(s)
	}); got[id].Key == "" {
		t.Error("an open iptables policy beside a loaded nftables should be reported")
	}
}

// The rows real osquery 5.24.1 gives for rules of iptables 1.8.11 (legacy),
// one rule at a time in the INPUT chain, as the collector's query reads them.
func TestLinuxFirewallRealRows(t *testing.T) {
	for _, c := range []struct {
		rule                                                                        string
		target, protocol, srcIP, srcMask, srcPort, dstIP, dstMask, dstPort, iniface string
		firewall                                                                    bool
	}{
		{"-j DROP", "DROP", "0", "0.0.0.0", "0.0.0.0", "", "0.0.0.0", "0.0.0.0", "", "all", true},
		{"! -s 192.168.1.0/24 -j DROP", "DROP", "0", "!192.168.1.0", "255.255.255.0", "", "0.0.0.0", "0.0.0.0", "", "all", true},
		{"-p tcp -j DROP", "DROP", "6", "0.0.0.0", "0.0.0.0", "65535:65535", "0.0.0.0", "0.0.0.0", "0:0", "all", true},
		{"-p tcp -j REJECT", "REJECT", "6", "0.0.0.0", "0.0.0.0", "3:0", "0.0.0.0", "0.0.0.0", "0:0", "all", true},
		{"-p tcp -j REJECT --reject-with tcp-reset", "REJECT", "6", "0.0.0.0", "0.0.0.0", "7:0", "0.0.0.0", "0.0.0.0", "0:0", "all", true},
		{"-p tcp --syn -j DROP", "DROP", "6", "0.0.0.0", "0.0.0.0", "0:65535", "0.0.0.0", "0.0.0.0", "0:65535", "all", true},
		{"-p tcp --dport 1:65535 -j DROP", "DROP", "6", "0.0.0.0", "0.0.0.0", "0:65535", "0.0.0.0", "0.0.0.0", "1:65535", "all", true},
		{"! -i lo -j DROP", "DROP", "0", "0.0.0.0", "0.0.0.0", "", "0.0.0.0", "0.0.0.0", "", "!lo", true},

		{"-s 203.0.113.9 -j DROP", "DROP", "0", "203.0.113.9", "255.255.255.255", "", "0.0.0.0", "0.0.0.0", "", "all", false},
		{"-s 0.0.0.0/8 -j DROP", "DROP", "0", "0.0.0.0", "255.0.0.0", "", "0.0.0.0", "0.0.0.0", "", "all", false},
		{"-d 192.0.2.5 -j DROP", "DROP", "0", "0.0.0.0", "0.0.0.0", "", "192.0.2.5", "255.255.255.255", "", "all", false},
		{"! -d 192.0.2.5 -j DROP", "DROP", "0", "0.0.0.0", "0.0.0.0", "", "!192.0.2.5", "255.255.255.255", "", "all", false},
		{"-p icmp -j DROP", "DROP", "1", "0.0.0.0", "0.0.0.0", "", "0.0.0.0", "0.0.0.0", "", "all", false},
		{"-p udp -j DROP", "DROP", "17", "0.0.0.0", "0.0.0.0", "65535:65535", "0.0.0.0", "0.0.0.0", "0:0", "all", false},
		{"! -p tcp -j DROP", "DROP", "", "0.0.0.0", "0.0.0.0", "65535:65535", "0.0.0.0", "0.0.0.0", "0:0", "all", false},
		{"-p tcp --dport 23 -j REJECT", "REJECT", "6", "0.0.0.0", "0.0.0.0", "0:65535", "0.0.0.0", "0.0.0.0", "23:23", "all", false},
		{"-p tcp --dport 1:1023 -j DROP", "DROP", "6", "0.0.0.0", "0.0.0.0", "0:65535", "0.0.0.0", "0.0.0.0", "1:1023", "all", false},
		{"-p tcp -m multiport --dports 23 -j DROP", "DROP", "6", "0.0.0.0", "0.0.0.0", "257:23", "0.0.0.0", "0.0.0.0", "0:0", "all", false},
		{"-p tcp -m multiport --dports 23,25 -j DROP", "DROP", "6", "0.0.0.0", "0.0.0.0", "513:23", "0.0.0.0", "0.0.0.0", "25:0", "all", false},
		{"-p tcp -m conntrack --ctstate INVALID -j DROP", "DROP", "6", "0.0.0.0", "0.0.0.0", "0:0", "0.0.0.0", "0.0.0.0", "0:0", "all", false},
	} {
		row := map[string]string{"chain": "INPUT", "policy": "ACCEPT", "target": c.target, "protocol": c.protocol, "src_ip": c.srcIP, "src_mask": c.srcMask,
			"src_port": c.srcPort, "dst_ip": c.dstIP, "dst_mask": c.dstMask, "dst_port": c.dstPort, "iniface": c.iniface}
		// osquery ends each chain with a row that holds its policy only.
		end := map[string]string{"chain": "INPUT", "policy": "ACCEPT", "target": "", "protocol": "", "src_ip": "", "src_mask": "", "src_port": "", "dst_ip": "", "dst_mask": "", "dst_port": "", "iniface": ""}
		got := firewallFindings(t, "pvebox", func(s *snapshot.Snapshot) { setRows(s, "iptables", []map[string]string{row, end}) })
		if none := got["firewall/pvebox"].Key == ""; none != c.firewall {
			t.Errorf("%s: taken for a firewall: %v, want %v", c.rule, none, c.firewall)
		}
		// An inventory of an earlier whitehat has no masks and no source port.
		if c.rule == "-s 203.0.113.9 -j DROP" {
			delete(row, "src_mask")
			delete(row, "src_port")
			delete(row, "dst_mask")
			if got := firewallFindings(t, "pvebox", func(s *snapshot.Snapshot) { setRows(s, "iptables", []map[string]string{row, end}) }); got["firewall/pvebox"].Key == "" {
				t.Error("one blocked address passed as a firewall in an inventory without masks")
			}
		}
	}
	// The check can only go by what the collector asks for: it read a mask
	// that the query never named, and one blocked address passed.
	for _, q := range collect.PackFor("linux") {
		if q.Name != "iptables" {
			continue
		}
		for _, col := range []string{"chain", "policy", "target", "protocol", "src_ip", "src_mask", "src_port", "dst_ip", "dst_mask", "dst_port"} {
			if !regexp.MustCompile(`\b` + col + `\b`).MatchString(q.SQL) {
				t.Errorf("the collector does not ask for %s", col)
			}
		}
		return
	}
	t.Error("the collector does not read iptables")
}

// A rule that hands everything to a chain of the owner's, as real osquery
// shows it: the firewall is where that chain refuses everything.
func TestLinuxFirewallOwnChain(t *testing.T) {
	rule := func(chain, policy, target, proto, src, mask, dport string) map[string]string {
		return map[string]string{"chain": chain, "policy": policy, "target": target, "protocol": proto, "src_ip": src, "src_mask": mask,
			"src_port": "", "dst_ip": "0.0.0.0", "dst_mask": "0.0.0.0", "dst_port": dport, "iniface": "all"}
	}
	end := func(chain, policy string) map[string]string {
		return map[string]string{"chain": chain, "policy": policy, "target": "", "protocol": "", "src_ip": "", "src_mask": "", "src_port": "", "dst_ip": "", "dst_mask": "", "dst_port": "", "iniface": ""}
	}
	all := func(chain, policy, target string) map[string]string {
		return rule(chain, policy, target, "0", "0.0.0.0", "0.0.0.0", "")
	}
	for name, c := range map[string]struct {
		rows     []map[string]string
		firewall bool
	}{
		"-A INPUT -j BLOCK, -A BLOCK -j DROP": {[]map[string]string{
			rule("INPUT", "ACCEPT", "ACCEPT", "6", "0.0.0.0", "0.0.0.0", "22:22"), all("INPUT", "ACCEPT", "BLOCK"), end("INPUT", "ACCEPT"),
			all("BLOCK", "", "DROP"), end("BLOCK", "")}, true},
		"through two chains": {[]map[string]string{
			all("INPUT", "ACCEPT", "ONE"), end("INPUT", "ACCEPT"), all("ONE", "", "TWO"), end("ONE", ""), all("TWO", "", "REJECT"), end("TWO", "")}, true},
		"the chain blocks one address": {[]map[string]string{
			all("INPUT", "ACCEPT", "BLOCK"), end("INPUT", "ACCEPT"),
			rule("BLOCK", "", "DROP", "0", "203.0.113.9", "255.255.255.255", ""), end("BLOCK", "")}, false},
		"only one address is handed on": {[]map[string]string{
			rule("INPUT", "ACCEPT", "BLOCK", "0", "203.0.113.9", "255.255.255.255", ""), end("INPUT", "ACCEPT"), all("BLOCK", "", "DROP"), end("BLOCK", "")}, false},
		"only one port is handed on": {[]map[string]string{
			rule("INPUT", "ACCEPT", "BLOCK", "6", "0.0.0.0", "0.0.0.0", "23:23"), end("INPUT", "ACCEPT"), all("BLOCK", "", "DROP"), end("BLOCK", "")}, false},
		"a chain nothing leads to": {[]map[string]string{
			end("INPUT", "ACCEPT"), all("BLOCK", "", "DROP"), end("BLOCK", "")}, false},
		"chains that lead to each other": {[]map[string]string{
			all("INPUT", "ACCEPT", "ONE"), end("INPUT", "ACCEPT"), all("ONE", "", "TWO"), end("ONE", ""), all("TWO", "", "ONE"), end("TWO", "")}, false},
		"a chain that is not there": {[]map[string]string{
			all("INPUT", "ACCEPT", "GONE"), end("INPUT", "ACCEPT")}, false},
	} {
		got := firewallFindings(t, "pvebox", func(s *snapshot.Snapshot) { setRows(s, "iptables", c.rows) })
		if none := got["firewall/pvebox"].Key == ""; none != c.firewall {
			t.Errorf("%s: taken for a firewall: %v, want %v", name, none, c.firewall)
		}
	}
}

func TestMacFirewall(t *testing.T) {
	c, err := charter.Load(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	host := c.Hosts[0].Name
	for state, want := range map[string]bool{"0": true, "1": false, "": false} {
		s := &snapshot.Snapshot{Host: host, Platform: "darwin", CollectedAt: Now.Add(-time.Hour), Tables: map[string]snapshot.Table{}}
		setRows(s, "mac_firewall", []map[string]string{{"global_state": state}})
		found := false
		for _, f := range Run(Input{Charter: c, Snapshots: map[string]*snapshot.Snapshot{host: s}, Feeds: fixtureFeeds(t), Now: Now}).Findings {
			found = found || f.Key == "firewall/"+host
		}
		if found != want {
			t.Errorf("global_state %q: finding = %v, want %v", state, found, want)
		}
	}
}
