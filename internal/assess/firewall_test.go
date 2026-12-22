package assess

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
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
	}); got[id].Key == "" || !strings.Contains(got[id].Detail, "single addresses or ports") {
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
