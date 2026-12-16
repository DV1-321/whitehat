package assess

import (
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

func sshRun(t *testing.T, change func(s *snapshot.Snapshot)) (map[string]Finding, string) {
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
	change(snaps["winbox"])
	res := Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now})
	out, note := map[string]Finding{}, ""
	for _, f := range res.Findings {
		if strings.HasPrefix(f.Key, "ssh/") {
			out[f.Key] = f
		}
	}
	for _, ch := range res.Checks {
		if ch.Host == "winbox" && ch.Name == "SSH sign-in" {
			note = ch.Status + ": " + ch.Note
		}
	}
	return out, note
}

func TestSSHAccess(t *testing.T) {
	const pw, acct = "ssh/winbox/passwords", "ssh/winbox/agent-accounts"
	serve := func(s *snapshot.Snapshot) {
		setRows(s, "listening_ports", append(s.Rows("listening_ports"), map[string]string{"port": "22", "protocol": "6", "address": "0.0.0.0", "process": "sshd.exe"}))
	}
	kind := func(k, n string) map[string]string {
		return map[string]string{"kind": k, "n": n, "first": "2026-11-20T08:00:00Z", "last": "2026-11-29T09:00:00Z"}
	}
	agent := func(s *snapshot.Snapshot) {
		setRows(s, "users", append(s.Rows("users"),
			map[string]string{"username": "Claude", "type": "local"}, map[string]string{"username": "agent", "type": "special"}))
	}

	// No SSH server: nothing is judged, whatever the accounts are called.
	if got, note := sshRun(t, agent); len(got) != 0 || note != "" {
		t.Fatalf("a host without an SSH server was judged: %v %q", got, note)
	}
	// A server, an inventory from an older collector, ordinary accounts.
	if got, note := sshRun(t, serve); len(got) != 0 || !strings.HasPrefix(note, "skip") {
		t.Fatalf("older inventory: %v %q", got, note)
	}
	// Keys only.
	got, note := sshRun(t, func(s *snapshot.Snapshot) {
		serve(s)
		setRows(s, "ssh_signins", []map[string]string{kind("key-accepted", "12"),
			{"kind": "log-start", "n": "900", "first": "2026-11-25T19:20:54.9877321Z", "last": "2026-11-30T09:22:22Z"}})
	})
	if len(got) != 0 || !strings.HasPrefix(note, "pass") || !strings.Contains(note, "12 sign-ins by key") || !strings.Contains(note, "since 2026-11-25, which is as far back") {
		t.Fatalf("keys only: %v %q", got, note)
	}
	// Keys only, and an account with a name guessers try: a low finding. The
	// account that nobody can sign in to is not named.
	got, _ = sshRun(t, func(s *snapshot.Snapshot) {
		serve(s)
		agent(s)
		setRows(s, "ssh_signins", nil)
	})
	if f, ok := got[acct]; !ok || f.Severity != "low" || !strings.Contains(f.Title, "(Claude)") || len(got) != 1 {
		t.Fatalf("agent account: %v", got)
	}
	// One refused password proves passwords are asked for.
	got, note = sshRun(t, func(s *snapshot.Snapshot) {
		serve(s)
		setRows(s, "ssh_signins", []map[string]string{kind("password-failed", "1"), kind("key-accepted", "3")})
	})
	if f, ok := got[pw]; !ok || f.Severity != "medium" || f.Facts["password_refused"] != "1" || f.Facts["key_accepted"] != "3" ||
		!strings.Contains(f.Recommendation, "No key file") || !strings.HasPrefix(note, "fail") {
		t.Fatalf("one refused password: %v %q", got, note)
	}
	// Many refused passwords, an agent account and a key file: high, one
	// finding, and the advice does not say that keys are missing.
	got, _ = sshRun(t, func(s *snapshot.Snapshot) {
		serve(s)
		agent(s)
		setRows(s, "ssh_server_files", []map[string]string{{"path": `C:\ProgramData\ssh\administrators_authorized_keys`}})
		setRows(s, "ssh_signins", []map[string]string{kind("password-accepted", "2"), kind("password-failed", "400")})
	})
	if f, ok := got[pw]; !ok || len(got) != 1 || f.Severity != "high" || !strings.Contains(f.Detail, "Claude") ||
		strings.Contains(f.Recommendation, "No key file") || strings.Contains(f.Detail, "agent,") {
		t.Fatalf("guessing: %v", got)
	}
}

// Where the sign-ins came from: a host of the charter is named, an address no
// host has is a finding, and many from one host make the round ask that host
// which program does it.
func TestSSHSources(t *testing.T) {
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	run := func(looks []Look, sources ...map[string]string) (*Result, string) {
		snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
		if err != nil {
			t.Fatal(err)
		}
		s := snaps["winbox"]
		setRows(s, "listening_ports", append(s.Rows("listening_ports"), map[string]string{"port": "22", "protocol": "6", "address": "0.0.0.0", "process": "sshd.exe"}))
		setRows(s, "ssh_signins", []map[string]string{{"kind": "key-accepted", "n": "740", "first": "2026-11-30T08:00:00Z", "last": "2026-11-30T09:00:00Z"},
			{"kind": "log-start", "n": "900", "first": "2026-11-30T08:00:00Z", "last": "2026-11-30T09:00:00Z"}})
		setRows(snaps["pvebox"], "interface_addresses", []map[string]string{{"interface": "vmbr0", "address": "10.20.0.5"}})
		setRows(s, "ssh_sources", sources)
		res := Run(Input{Charter: c, Snapshots: snaps, Looks: looks, Feeds: fixtureFeeds(t), Now: Now})
		for _, ch := range res.Checks {
			if ch.Host == "winbox" && ch.Name == "SSH sign-in sources" {
				return res, ch.Status + ": " + ch.Note
			}
		}
		return res, ""
	}
	src := func(kind, addr, n string) map[string]string {
		return map[string]string{"kind": kind, "source": addr, "n": n, "last": "2026-11-30T09:00:00Z"}
	}
	finding := func(res *Result) *Finding {
		for i, f := range res.Findings {
			if f.Key == "ssh/winbox/unknown-source" {
				return &res.Findings[i]
			}
		}
		return nil
	}

	// Many from a host of the charter: named, no finding, and a closer look asked.
	res, note := run(nil, src("key-accepted", "10.20.0.5", "728"), src("key-accepted", "127.0.0.1", "2"))
	if finding(res) != nil || !strings.HasPrefix(note, "pass") || !strings.Contains(note, "pvebox: 728") || !strings.Contains(note, "winbox itself: 2") ||
		!strings.Contains(note, "since 2026-11-30") || !strings.Contains(note, "asks pvebox") {
		t.Fatalf("from a host of the charter: %q", note)
	}
	if len(res.Asks) != 1 || res.Asks[0].Host != "pvebox" || res.Asks[0].Look != "scripts" || !strings.Contains(res.Asks[0].Why, "728 SSH sign-ins to winbox") {
		t.Fatalf("asks: %+v", res.Asks)
	}
	// It is measured for the round to remember: per hour, and not the host's
	// sign-ins to itself.
	if len(res.Habits) != 1 || res.Habits[0].Key != "ssh-in/winbox/pvebox" || res.Habits[0].PerHour <= 0 || res.Habits[0].Last.IsZero() ||
		len(res.HabitHosts) != 1 || res.HabitHosts[0] != "winbox" {
		t.Fatalf("habits: %+v on %v", res.Habits, res.HabitHosts)
	}
	// The answer the round kept names the program, and nothing is asked again.
	res, note = run([]Look{{Host: "pvebox", Name: "scripts", At: Now, Rows: []map[string]string{
		{"name": "scp", "parent": "bash", "parent_script": "/root/mirror.sh"}, {"name": "python3", "script": ""}}}},
		src("key-accepted", "10.20.0.5", "728"))
	if len(res.Asks) != 0 || !strings.Contains(note, "scp, started by bash running /root/mirror.sh") || strings.Contains(note, "python3") {
		t.Fatalf("answered: %q %+v", note, res.Asks)
	}
	// A few from a host of the charter: nothing is asked.
	if res, _ = run(nil, src("key-accepted", "10.20.0.5", "5")); len(res.Asks) != 0 {
		t.Fatalf("a few sign-ins asked for a look: %+v", res.Asks)
	}
	// Let in from an address no host has: a finding. Refused ones alone are not.
	res, note = run(nil, src("key-accepted", "203.0.113.9", "3"), src("password-failed", "198.51.100.7", "40"), src("key-accepted", "10.20.0.5", "1"))
	f := finding(res)
	if f == nil || f.Severity != "medium" || !strings.HasPrefix(note, "fail") || !strings.Contains(f.Detail, "203.0.113.9: 3 sign-ins") || strings.Contains(f.Detail, "198.51.100.7") ||
		len(f.Substance) != 1 || f.Substance[0] != "SSH sign-in to winbox from 203.0.113.9" {
		t.Fatalf("stranger: %q %+v", note, f)
	}
	// An older inventory: skipped, not judged.
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	s := snaps["winbox"]
	setRows(s, "listening_ports", append(s.Rows("listening_ports"), map[string]string{"port": "22", "protocol": "6", "address": "0.0.0.0", "process": "sshd.exe"}))
	for _, ch := range Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now}).Checks {
		if ch.Host == "winbox" && ch.Name == "SSH sign-in sources" && ch.Status != "skip" {
			t.Fatalf("older inventory: %+v", ch)
		}
	}
}

// A log says "none in 30 days" only when it holds 30 days.
func TestLogReach(t *testing.T) {
	note := func(change func(s *snapshot.Snapshot)) string {
		root := testutil.Root()
		c, _ := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
		snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
		if err != nil {
			t.Fatal(err)
		}
		for _, table := range []string{"events_defender", "events_security", "events_system", "events_application", "new_services"} {
			setRows(snaps["winbox"], table, nil)
		}
		change(snaps["winbox"])
		for _, ch := range Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now}).Checks {
			if ch.Host == "winbox" && ch.Name == "logs and scan records" {
				return ch.Note
			}
		}
		return ""
	}
	if n := note(func(s *snapshot.Snapshot) {}); !strings.Contains(n, "no Defender detections in 30 days at most (how far back that log goes was not read)") {
		t.Fatalf("reach not read: %q", n)
	}
	if n := note(func(s *snapshot.Snapshot) {
		setRows(s, "reach_defender", []map[string]string{{"n": "9000", "first": "2026-01-02T00:00:00Z"}})
		setRows(s, "reach_system", []map[string]string{{"n": "9000", "first": "2026-01-02T00:00:00Z"}})
	}); !strings.Contains(n, "no Defender detections in 30 days;") || strings.Contains(n, "System log was read") || strings.Contains(n, "wevtutil") {
		t.Fatalf("a deep log: %q", n)
	}
	if n := note(func(s *snapshot.Snapshot) {
		setRows(s, "reach_defender", []map[string]string{{"n": "40", "first": "2026-11-28T06:00:00.5Z"}})
	}); !strings.Contains(n, "no Defender detections since 2026-11-28, which is as far back as that log goes") || !strings.Contains(n, `wevtutil sl "Microsoft-Windows-Windows Defender/Operational"`) {
		t.Fatalf("a short log: %q", n)
	}
}

// An inventory is what a host says about itself. It vouches for an address of
// a home network's own ranges, and never for one on the internet, one the
// charter gives to a host, or one two hosts both claim.
func TestInventoryVouchesForItsOwnRangesOnly(t *testing.T) {
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	if err != nil {
		t.Fatal(err)
	}
	for i := range c.Hosts {
		if c.Hosts[i].Name == "winbox" {
			c.Hosts[i].Address = "10.20.0.50"
		}
	}
	addr := func(a ...string) (rows []map[string]string) {
		for _, x := range a {
			rows = append(rows, map[string]string{"interface": "eth0", "address": x})
		}
		return rows
	}
	setRows(snaps["pvebox"], "interface_addresses", addr("10.20.0.5", "203.0.113.9", "100.72.0.9", "FD7A:115C:A1E0::9", "10.20.0.50", "10.20.0.88", "fe80::1%eth0", "10.20.0.6"))
	setRows(snaps["winbox"], "interface_addresses", addr("10.20.0.88", "192.168.1.7"))
	r := &run{in: Input{Charter: c, Snapshots: snaps}}
	for a, want := range map[string]string{
		"10.20.0.5":         "pvebox",
		"10.20.0.6":         "pvebox", // a row after the one two hosts claim
		"100.72.0.9":        "pvebox", // the overlay network's range
		"fd7a:115c:a1e0::9": "pvebox", // however it is spelled
		"192.168.1.7":       "winbox",
		"10.20.0.50":        "winbox", // the charter's word, whatever an inventory says
		"203.0.113.9":       "",       // on the internet: no inventory makes it yours
		"10.20.0.88":        "",       // claimed by two
		"fe80::1":           "",
		"198.51.100.1":      "",
	} {
		if got := r.hostOf(a); got != want {
			t.Errorf("hostOf(%s) = %q, want %q", a, got, want)
		}
	}
}
