package drift

import (
	"strings"
	"testing"
)

// What Windows changes by itself is not a change; a different program, a
// second rule or a rule that now lets traffic in still is.
func TestStableMatching(t *testing.T) {
	ifs := func(addr string) []map[string]string {
		return []map[string]string{
			{"interface": "74", "address": addr, "friendly_name": "vEthernet (Default Switch)"},
			{"interface": "12", "address": "192.168.1.16", "friendly_name": "Wi-Fi"},
		}
	}
	svchost := `C:\Windows\System32\svchost.exe`
	prev := snap(map[string][]map[string]string{
		"interface_addresses": ifs("172.24.208.1"),
		"programs":            {{"name": "Microsoft.SecHealthUI", "version": "1000.29680.1000.0"}},
		"listening_ports": {
			{"port": "139", "protocol": "6", "address": "172.24.208.1", "process": "System"},
			{"port": "67", "protocol": "17", "address": "172.24.208.1", "process": "svchost.exe", "process_path": svchost},
			{"port": "7680", "protocol": "6", "address": "0.0.0.0", "process": "svchost.exe", "process_path": svchost},
		},
		"firewall_rules": {
			{"name": "@{Microsoft.SecHealthUI_1000.29680.1000.0_x64__8wekyb3d8bbwe?ms-resource://x}", "protocol": "Any", "remote_addresses": "*", "action": "Allow", "profile_public": "0"},
			{"name": "Game", "app_name": `C:\Games\game.exe`, "protocol": "TCP", "local_ports": "*", "remote_addresses": "*", "action": "Block", "profile_public": "1"},
			{"name": "Tool", "app_name": `C:\Tools\tool.exe`, "protocol": "TCP", "local_ports": "*", "remote_addresses": "*", "action": "Allow", "profile_public": "0"},
		},
		"scheduled_tasks": {
			{"path": `\SoftLanding\S-1-5-21-1\ActionCenterDeferralTask-{2f672997-8e2d-4027-88c2-3682298d4aac}`, "action": "", "enabled": "1", "hidden": "1"},
		},
	})
	cur := snap(map[string][]map[string]string{
		// The Default Switch came back with a new address.
		"interface_addresses": ifs("172.29.112.1"),
		"programs":            {{"name": "Microsoft.SecHealthUI", "version": "1000.29700.1004.0"}},
		"listening_ports": {
			{"port": "139", "protocol": "6", "address": "172.29.112.1", "process": "System"},
			{"port": "67", "protocol": "17", "address": "172.29.112.1", "process": "svchost.exe", "process_path": svchost},
			// Same port and name, another program.
			{"port": "7680", "protocol": "6", "address": "0.0.0.0", "process": "svchost.exe", "process_path": `C:\Users\Public\svchost.exe`},
		},
		"firewall_rules": {
			// The Store app updated, and its rule's name with it.
			{"name": "@{Microsoft.SecHealthUI_1000.29700.1004.0_x64__8wekyb3d8bbwe?ms-resource://x}", "protocol": "Any", "remote_addresses": "*", "action": "Allow", "profile_public": "0"},
			// A blocked program now let in, beside the block rule.
			{"name": "Game", "app_name": `C:\Games\game.exe`, "protocol": "TCP", "local_ports": "*", "remote_addresses": "*", "action": "Block", "profile_public": "1"},
			{"name": "Game", "app_name": `C:\Games\game.exe`, "protocol": "TCP", "local_ports": "*", "remote_addresses": "*", "action": "Allow", "profile_public": "1"},
			// An allow rule now also on public networks.
			{"name": "Tool", "app_name": `C:\Tools\tool.exe`, "protocol": "TCP", "local_ports": "*", "remote_addresses": "*", "action": "Allow", "profile_public": "1"},
		},
		"scheduled_tasks": {
			// Windows made its task again, with a new GUID.
			{"path": `\SoftLanding\S-1-5-21-1\ActionCenterDeferralTask-{c5e52d48-107f-4bb5-93c6-78318eb3bb55}`, "action": "", "enabled": "1", "hidden": "1"},
		},
	})
	changes, _ := Compare(prev, cur)
	got := map[string]Change{}
	var all []string
	for _, c := range changes {
		if c.Table == "interface_addresses" || c.Table == "programs" {
			continue
		}
		all = append(all, c.Line())
		got[c.Table+" "+c.Kind+" "+c.Subject] = c
	}
	want := []string{
		"listening_ports changed tcp/7680 on 0.0.0.0 (svchost.exe)",
		`firewall_rules added Game / C:\Games\game.exe / TCP / * / *`,
		`firewall_rules changed Tool / C:\Tools\tool.exe / TCP / * / *`,
	}
	for _, w := range want {
		if _, ok := got[w]; !ok {
			t.Errorf("missing %q in:\n%s", w, strings.Join(all, "\n"))
		}
	}
	if len(all) != len(want) {
		t.Errorf("%d changes, want %d:\n%s", len(all), len(want), strings.Join(all, "\n"))
	}
	if c := got[`firewall_rules added Game / C:\Games\game.exe / TCP / * / *`]; c.Row["action"] != "Allow" {
		t.Errorf("the added rule is the block rule: %v", c.Row)
	}
	if c := got[`firewall_rules changed Tool / C:\Tools\tool.exe / TCP / * / *`]; c.Was["profile_public"] != "0" || c.Row["profile_public"] != "1" {
		t.Errorf("changed rule: was %v, is %v", c.Was, c.Row)
	}
	// The IDs Compare gives are those IDs gives for the snapshot.
	ids := map[string]bool{}
	for _, id := range IDs(cur, "listening_ports") {
		ids[id] = true
	}
	c := got["listening_ports changed tcp/7680 on 0.0.0.0 (svchost.exe)"]
	if c.ID == "" || !ids[c.ID] {
		t.Errorf("ID %q is not among the snapshot's", c.ID)
	}
	if c.WasRows[0]["process_path"] != svchost || c.Rows[0]["process_path"] != `C:\Users\Public\svchost.exe` {
		t.Errorf("rows of the changed listener: was %v, is %v", c.WasRows, c.Rows)
	}
	// Another program behind the port has another ID.
	for _, id := range IDs(prev, "listening_ports") {
		if id == c.ID {
			t.Errorf("the listener kept its ID with another program: %q", id)
		}
	}
	// The renamed Store rule has the same ID before and after.
	a, b := IDs(prev, "firewall_rules"), IDs(cur, "firewall_rules")
	if !strings.Contains(strings.Join(b, "\n"), a[0]) && !strings.Contains(strings.Join(b, "\n"), a[1]) {
		t.Errorf("no ID kept across the Store update:\n%v\n%v", a, b)
	}
}

// A second SoftLanding task of the same family is an addition, not hidden in
// the first.
func TestStableTwinsAreCounted(t *testing.T) {
	task := func(guid string) map[string]string {
		return map[string]string{"path": `\SoftLanding\S-1-5-21-1\ActionCenterDeferralTask-{` + guid + `}`, "action": "", "enabled": "1", "hidden": "1"}
	}
	prev := snap(map[string][]map[string]string{"scheduled_tasks": {task("2f672997-8e2d-4027-88c2-3682298d4aac")}})
	cur := snap(map[string][]map[string]string{"scheduled_tasks": {task("c5e52d48-107f-4bb5-93c6-78318eb3bb55"), task("11111111-2222-3333-4444-555555555555")}})
	changes, _ := Compare(prev, cur)
	if len(changes) != 1 || changes[0].Kind != "added" {
		t.Fatalf("want one added task, got:\n%s", lines(changes))
	}
	// Its ID is its own path, not the family's: Windows' earlier tasks do not
	// make it known.
	for _, id := range IDs(prev, "scheduled_tasks") {
		if id == changes[0].ID {
			t.Errorf("the new task has the ID of Windows' earlier one: %q", id)
		}
	}
	// Without the snapshots' adapters, addresses are compared as read.
	a := snap(map[string][]map[string]string{"listening_ports": {{"port": "139", "protocol": "6", "address": "172.24.208.1", "process": "System"}},
		"interface_addresses": {{"address": "172.24.208.1", "friendly_name": "vEthernet (Default Switch)"}}})
	b := snap(map[string][]map[string]string{"listening_ports": {{"port": "139", "protocol": "6", "address": "172.29.112.1", "process": "System"}}})
	if changes, _ := Compare(a, b); len(changes) != 2 {
		t.Errorf("one side without adapters: want the address change, got:\n%s", lines(changes))
	}
}
