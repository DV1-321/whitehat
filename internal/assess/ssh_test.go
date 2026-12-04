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
			{"kind": "log-start", "n": "900", "first": "2026-03-04T19:20:54.9877321Z", "last": "2026-03-04T20:22:22Z"}})
	})
	if len(got) != 0 || !strings.HasPrefix(note, "pass") || !strings.Contains(note, "12 sign-ins by key") || !strings.Contains(note, "since 2026-03-04, which is as far back") {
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
