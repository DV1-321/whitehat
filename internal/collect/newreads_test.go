package collect

import (
	"slices"
	"strings"
	"testing"
)

// The tables added for open connections, sign-ins and Time Machine are the
// ones the owner allowed, on the systems that have them, and no others.
func TestApprovedNewTables(t *testing.T) {
	want := map[string][]string{
		linux:   {"process_open_sockets", "last"},
		windows: {"process_open_sockets"},
		darwin:  {"process_open_sockets", "last", "time_machine_backups", "time_machine_destinations"},
	}
	for p, tables := range want {
		al := Allowlist(p)
		for _, tb := range tables {
			if !slices.Contains(al, tb) {
				t.Errorf("%s: %s is not asked", p, tb)
			}
		}
	}
	for _, tb := range []string{"last", "time_machine_backups"} {
		if slices.Contains(Allowlist(windows), tb) {
			t.Errorf("windows asks %s", tb)
		}
	}
	// Connections never carry what was sent: only addresses, ports, state and
	// the program.
	for _, q := range Pack {
		if q.Name == "connections" {
			for _, col := range []string{"cmdline", "socket", "net_namespace", "fd"} {
				if strings.Contains(q.SQL, "s."+col) || strings.Contains(q.SQL, "p."+col) {
					t.Errorf("connections reads %s", col)
				}
			}
		}
	}
}

// The live watch reads accounts and connections, and service paths keep only
// the program.
func TestLiveReadsAccountsAndConnections(t *testing.T) {
	for _, p := range []string{linux, windows, darwin} {
		names := map[string]bool{}
		for _, q := range LivePack(p) {
			names[q.Name] = true
		}
		if !names["users"] || !names["connections"] {
			t.Errorf("%s: live pack lacks users or connections: %v", p, names)
		}
	}
	for _, q := range PackFor(windows) {
		if q.Name == "services" && q.Redact["path"] != "program-only" {
			t.Errorf("service paths keep their arguments: %v", q.Redact)
		}
	}
}
