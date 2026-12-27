package drift

import (
	"strings"
	"testing"

	"whitehat/internal/snapshot"
)

func snap(tables map[string][]map[string]string) *snapshot.Snapshot {
	s := &snapshot.Snapshot{Host: "h", Tables: map[string]snapshot.Table{}}
	for n, rows := range tables {
		s.Tables[n] = snapshot.Table{Source: "osquery", Rows: rows}
	}
	return s
}

func lines(cs []Change) string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Line())
	}
	return strings.Join(out, "\n")
}

func TestCompare(t *testing.T) {
	prev := snap(map[string][]map[string]string{
		"uptime": {{"total_seconds": "10"}},
		"admins": {{"username": "alex", "groupname": "Administrators"}},
		"programs": {
			{"name": "Git", "version": "2.50", "install_date": "20260101"},
			{"name": "Old", "version": "1"},
		},
		"secureboot": {{"secure_boot": "1", "setup_mode": "0"}},
		"listening_ports": {
			{"pid": "4", "port": "445", "protocol": "6", "address": "0.0.0.0", "process": "System"},
			{"pid": "700", "port": "49664", "protocol": "6", "address": "0.0.0.0", "process": "lsass.exe"},
		},
		"services": {{"name": "CDPUserSvc_1a2b3c", "status": "RUNNING", "start_type": "AUTO_START"}},
		"users":    {{"username": "alex"}},
	})
	cur := snap(map[string][]map[string]string{
		"uptime": {{"total_seconds": "99"}},
		"admins": {{"username": "alex", "groupname": "Administrators"}, {"username": "eve", "groupname": "Administrators"}},
		"programs": {
			{"name": "Git", "version": "2.51", "install_date": "20261201"},
		},
		"secureboot": {{"secure_boot": "0", "setup_mode": "0"}},
		"listening_ports": {
			// Same listeners: a new pid and a new dynamic port are not changes.
			{"pid": "8", "port": "445", "protocol": "6", "address": "0.0.0.0", "process": "System"},
			{"pid": "900", "port": "49670", "protocol": "6", "address": "0.0.0.0", "process": "lsass.exe"},
			{"pid": "55", "port": "8081", "protocol": "6", "address": "0.0.0.0", "process": "upd.exe", "process_path": `C:\Temp\upd.exe`},
		},
		"services": {{"name": "CDPUserSvc_9f8e7d", "status": "STOPPED", "start_type": "AUTO_START"}},
		"patches":  {{"hotfix_id": "KB1"}},
	})
	got, notCompared := Compare(prev, cur)
	want := []string{
		"admins: added eve / Administrators",
		"listening_ports: added tcp/8081 on 0.0.0.0 (upd.exe) (process_path=C:\\Temp\\upd.exe)",
		"programs: Git changed from version=2.50 to version=2.51",
		"programs: removed Old",
		"secureboot: secureboot changed from secure_boot=1 to secure_boot=0",
	}
	if lines(got) != strings.Join(want, "\n") {
		t.Errorf("changes:\n%s\nwant:\n%s", lines(got), strings.Join(want, "\n"))
	}
	if strings.Join(notCompared, ",") != "patches,users" {
		t.Errorf("notCompared = %v", notCompared)
	}
}

// The same rows in another order, and the same program listed twice, are not changes.
func TestRowOrderIsNotAChange(t *testing.T) {
	a := snap(map[string][]map[string]string{"programs": {{"name": "X", "version": "1"}, {"name": "X", "version": "2"}, {"name": "Y", "version": "3"}}})
	b := snap(map[string][]map[string]string{"programs": {{"name": "Y", "version": "3"}, {"name": "X", "version": "2"}, {"name": "X", "version": "1"}}})
	if got, _ := Compare(a, b); len(got) != 0 {
		t.Errorf("unexpected changes: %s", lines(got))
	}
}

// A table that failed to collect in one snapshot is not read as "all rows removed".
func TestFailedTableNotCompared(t *testing.T) {
	a := snap(map[string][]map[string]string{"users": {{"username": "alex"}}})
	b := snap(nil)
	b.Tables["users"] = snapshot.Table{Error: "timeout"}
	got, notCompared := Compare(a, b)
	if len(got) != 0 || len(notCompared) != 1 {
		t.Errorf("got %s, notCompared %v", lines(got), notCompared)
	}
}

// A newer whitehat that reads one more column of a table has found nothing
// changed on the computer. A change in what both read still shows.
func TestOneMoreColumnIsNotAChange(t *testing.T) {
	rule := func(iface string, more map[string]string) map[string]string {
		row := map[string]string{"chain": "INPUT", "target": "DROP", "src_ip": "203.0.113.9", "policy": iface}
		for k, v := range more {
			row[k] = v
		}
		return row
	}
	side := func(query string, row map[string]string) *snapshot.Snapshot {
		s := snap(nil)
		s.Tables["iptables"] = snapshot.Table{Query: query, Rows: []map[string]string{row}}
		return s
	}
	const before, after = "SELECT chain, policy, target, src_ip FROM iptables;", "SELECT chain, policy, target, src_ip, src_mask FROM iptables;"
	mask := map[string]string{"src_mask": "255.255.255.255"}
	if got, _ := Compare(side(before, rule("ACCEPT", nil)), side(after, rule("ACCEPT", mask))); len(got) != 0 {
		t.Errorf("a column read for the first time: %s", lines(got))
	}
	if got, _ := Compare(side(before, rule("ACCEPT", nil)), side(after, rule("DROP", mask))); len(got) != 1 || strings.Contains(lines(got), "src_mask") {
		t.Errorf("the policy changed as well: %s", lines(got))
	}
	if got, _ := Compare(side(after, rule("ACCEPT", mask)), side(after, rule("ACCEPT", map[string]string{"src_mask": "255.255.255.0"}))); len(got) != 1 {
		t.Errorf("a mask that both read changed: %s", lines(got))
	}
}
