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

// What a Mac's launch item starts: the program, or the script a shell is
// handed, and never the other arguments.
func TestLaunchProgram(t *testing.T) {
	for in, want := range map[string]string{
		"/opt/tool/agent\t":                                       "/opt/tool/agent",
		"/opt/tool/agent\tagent --token s3cret":                   "/opt/tool/agent",
		"\t/Library/Tool/helper --key abc /etc/x":                 "/Library/Tool/helper",
		"\t/bin/sh /private/tmp/run.sh --password hunter2":        "/private/tmp/run.sh",
		"/bin/bash\tbash -c /Users/Shared/x.sh":                   "/Users/Shared/x.sh",
		"\t/usr/bin/python3 -m http.server":                       "/usr/bin/python3",
		"\t/usr/bin/env python3.12 /var/folders/ab/T/p.py secret": "/var/folders/ab/T/p.py",
		"\t/usr/local/bin/python3.12 ~/Library/job.py":            "~/Library/job.py",
		"\t/usr/bin/osascript -e tell":                            "/usr/bin/osascript",
		"\t":                                                      "",
		"":                                                        "",
	} {
		if got := LaunchProgram(in); got != want {
			t.Errorf("LaunchProgram(%q) = %q, want %q", in, got, want)
		}
	}
	found := false
	for _, q := range PackFor(darwin) {
		if q.Name == "launch_items" {
			found = q.Redact["program"] == "launch-program" && strings.Contains(q.SQL, "NOT LIKE '/System/%'") && !strings.Contains(q.SQL, "SELECT *")
		}
	}
	if !found || slices.Contains(Allowlist(windows), "launchd") || slices.Contains(Allowlist(linux), "launchd") || !slices.Contains(Allowlist(darwin), "launchd") {
		t.Error("launch items are read on a Mac only, without Apple's own, and cut down to the program")
	}
}
