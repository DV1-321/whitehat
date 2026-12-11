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

const wsl = "vEthernet (WSL (Hyper-V firewall))"

// withVMs gives a copy of s a WSL switch and the virtual machines behind it.
func withVMs(s *snapshot.Snapshot, at time.Time, lan string, vms ...string) *snapshot.Snapshot {
	c := *s
	c.CollectedAt = at
	c.SHA256 = at.String()
	c.Tables = map[string]snapshot.Table{}
	for k, v := range s.Tables {
		c.Tables[k] = v
	}
	ifs := append([]map[string]string{}, s.Rows("interface_addresses")...)
	ifs = append(ifs,
		map[string]string{"address": "172.21.192.1", "mask": "255.255.240.0", "friendly_name": wsl},
		map[string]string{"address": "169.254.5.13", "mask": "255.255.0.0", "friendly_name": "vEthernet (Default Switch)"})
	setRows(&c, "interface_addresses", ifs)
	var arp []map[string]string
	for i, a := range vms {
		arp = append(arp, map[string]string{"address": a, "mac": "00:15:5D:1A:B6:A" + string(rune('0'+i)), "interface": lan})
	}
	setRows(&c, "arp_cache", arp)
	return &c
}

func vmRun(t *testing.T, history bool, change func(cur, prev map[string]*snapshot.Snapshot)) (*Result, Finding, bool) {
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
	prev := map[string]*snapshot.Snapshot{}
	for name, s := range snaps {
		prev[name] = s
	}
	change(snaps, prev)
	in := Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now}
	if history {
		in.History = map[string][]*snapshot.Snapshot{}
		for name, s := range snaps {
			in.History[name] = []*snapshot.Snapshot{prev[name], s}
		}
	}
	r := Run(in)
	for _, f := range r.Findings {
		if f.Key == "network/unlisted-devices" {
			return r, f, true
		}
	}
	return r, Finding{}, false
}

// A computer's own virtual machines behind its own Hyper-V switch are left out,
// as many as were there before; what only looks like one is not.
func TestNeighbourVirtualMachines(t *testing.T) {
	const own = "00:15:5d:c0:f9:6d"
	w := func(cur map[string]*snapshot.Snapshot) *snapshot.Snapshot { return cur["winbox"] }
	empty := func(cur map[string]*snapshot.Snapshot) {
		for name, s := range cur {
			if name != "winbox" {
				setRows(s, "arp_cache", []map[string]string{})
			}
		}
	}

	// No history: the virtual machine is left out, and the check says so.
	r, _, found := vmRun(t, false, func(cur, prev map[string]*snapshot.Snapshot) {
		empty(cur)
		cur["winbox"] = withVMs(w(cur), Now, own, "172.21.200.135")
	})
	if found {
		t.Error("a virtual machine behind the WSL switch was listed")
	}
	if c := checkOf(t, r, "winbox", "other devices"); c.Status != "pass" || !strings.Contains(c.Note, "1 virtual machine") {
		t.Errorf("check = %+v", c)
	}

	// The local end is not Hyper-V's: a device made to look like a virtual
	// machine is listed.
	_, f, found := vmRun(t, false, func(cur, prev map[string]*snapshot.Snapshot) {
		empty(cur)
		cur["winbox"] = withVMs(w(cur), Now, "f0:b6:1e:94:ec:dd", "172.21.200.135")
	})
	if !found || !strings.Contains(f.Detail, "172.21.200.135") {
		t.Errorf("a look-alike behind a real adapter was left out: %q", f.Detail)
	}

	// A switch named vEthernet that carries a network the charter or an
	// inventory knows is not a switch of the computer's own.
	_, f, found = vmRun(t, false, func(cur, prev map[string]*snapshot.Snapshot) {
		empty(cur)
		s := withVMs(w(cur), Now, own)
		var lan string
		for _, other := range cur {
			if other != w(cur) {
				for _, row := range other.Rows("interface_addresses") {
					if a := row["address"]; lanAddr(a) {
						lan = a
					}
				}
			}
		}
		if lan == "" {
			t.Skip("no other host has an IPv4 address in the test inventory")
		}
		parts := strings.Split(lan, ".")
		spoof := strings.Join(append(parts[:3], "200"), ".")
		ifs := append(s.Rows("interface_addresses"), map[string]string{"address": strings.Join(append(parts[:3:3], "250"), "."), "mask": "255.255.255.0", "friendly_name": "vEthernet (LAN)"})
		setRows(s, "interface_addresses", ifs)
		setRows(s, "arp_cache", []map[string]string{{"address": spoof, "mac": "00:15:5d:00:00:99", "interface": own}})
		cur["winbox"] = s
	})
	if !found {
		t.Error("a Hyper-V address on the home network was left out")
	}

	// With history: as many as before are left out; one more lists all behind
	// that switch, named as virtual machines.
	_, _, found = vmRun(t, true, func(cur, prev map[string]*snapshot.Snapshot) {
		empty(cur)
		prev["winbox"] = withVMs(w(cur), Now.Add(-24*time.Hour), own, "172.21.200.135")
		cur["winbox"] = withVMs(w(cur), Now, own, "172.21.203.7")
	})
	if found {
		t.Error("the one virtual machine the computer always has was listed")
	}
	_, f, found = vmRun(t, true, func(cur, prev map[string]*snapshot.Snapshot) {
		empty(cur)
		prev["winbox"] = withVMs(w(cur), Now.Add(-24*time.Hour), own, "172.21.200.135")
		cur["winbox"] = withVMs(w(cur), Now, own, "172.21.203.7", "172.21.203.8")
	})
	if !found || !strings.Contains(f.Detail, "a virtual machine on winbox behind "+wsl) {
		t.Fatalf("one virtual machine more was not listed: %q", f.Detail)
	}
	if strings.Join(f.Substance, "|") != "virtual machine on winbox behind "+wsl {
		t.Errorf("substance = %q", f.Substance)
	}
}
