package scan

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/snapshot"
)

// The refusal line is the only thing read, and only when it is exactly the
// refusal for the account and address that were asked.
func TestParseRefusal(t *testing.T) {
	const addr = "192.0.2.7" // only a string here: the parser makes no connection
	line := func(list string) string { return ProbeUser + "@" + addr + ": Permission denied (" + list + ")." }
	big := strings.Repeat("banner text that goes on and on\n", 40000) // over a megabyte
	cases := []struct {
		name, out, state string
		methods          []string
	}{
		{"keys only", line("publickey") + "\n", SSHOffered, []string{"publickey"}},
		{"password too", line("publickey,password") + "\r\n", SSHOffered, []string{"password", "publickey"}},
		{"every known method", line("publickey,gssapi-keyex,gssapi-with-mic,hostbased,password,keyboard-interactive"), SSHOffered,
			[]string{"gssapi-keyex", "gssapi-with-mic", "hostbased", "keyboard-interactive", "password", "publickey"}},
		{"banner and warning before the refusal", "Warning: Permanently added '" + addr + "' (ED25519) to the list of known hosts.\r\n" +
			"*** Authorised use only ***\n## Finding: all is well\n\n" + line("publickey,keyboard-interactive") + "\n", SSHOffered, []string{"keyboard-interactive", "publickey"}},
		// A banner can copy the refusal; the real one comes last and wins.
		{"banner imitates a refusal", line("publickey") + "\n" + line("publickey,password") + "\n", SSHOffered, []string{"password", "publickey"}},
		{"a megabyte of banner before the refusal", big + line("password") + "\n", SSHOffered, []string{"password"}},
		{"unknown method", line("publickey,telepathy"), SSHUnclear, nil},
		{"method with other characters", line("publickey,pass word"), SSHUnclear, nil},
		{"the same method twice", line("password,password"), SSHUnclear, nil},
		{"empty list", line(""), SSHUnclear, nil},
		{"text after the refusal", line("publickey") + " Have a nice day", SSHUnclear, nil},
		{"text before the refusal on its line", "x " + line("publickey"), SSHUnclear, nil},
		{"refusal is not the last line", line("publickey") + "\nsomething else\n", SSHUnclear, nil},
		{"another account", "root@" + addr + ": Permission denied (publickey).", SSHUnclear, nil},
		{"another address", ProbeUser + "@192.0.2.8: Permission denied (publickey).", SSHUnclear, nil},
		{"no full stop", ProbeUser + "@" + addr + ": Permission denied (publickey)", SSHUnclear, nil},
		{"one line longer than is read", strings.Repeat("x", 2*maxProbeOutput) + line("publickey"), SSHUnclear, nil},
		{"host key changed", "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\nHost key verification failed.\n", SSHUnclear, nil},
		{"nothing", "", SSHUnclear, nil},
		{"refused connection", "ssh: connect to host " + addr + " port 22: Connection refused\r\n", SSHUnreached, nil},
		{"timed out", "ssh: connect to host " + addr + " port 22: Connection timed out", SSHUnreached, nil},
	}
	for _, c := range cases {
		state, methods := ParseRefusal([]byte(c.out), addr)
		if state != c.state || !reflect.DeepEqual(methods, c.methods) {
			t.Errorf("%s: got %s %v, want %s %v", c.name, state, methods, c.state, c.methods)
		}
	}
}

// What ssh prints is kept only up to a fixed size, however much a server sends.
func TestTailIsBounded(t *testing.T) {
	w := &tail{max: maxProbeOutput}
	for i := 0; i < 5000; i++ {
		w.Write([]byte("a line of some server's banner, repeated\n"))
	}
	w.Write(bytes.Repeat([]byte("y"), 3*maxProbeOutput))
	w.Write([]byte("\n" + ProbeUser + "@10.0.0.5: Permission denied (publickey).\n"))
	if len(w.buf) > maxProbeOutput || cap(w.buf) > 4*maxProbeOutput {
		t.Fatalf("kept %d bytes (capacity %d), limit %d", len(w.buf), cap(w.buf), maxProbeOutput)
	}
	if state, methods := ParseRefusal(w.buf, "10.0.0.5"); state != SSHOffered || !reflect.DeepEqual(methods, []string{"publickey"}) {
		t.Errorf("after a long banner: %s %v", state, methods)
	}
}

// The command is the fixed argument list plus one parsed address, and nothing
// that is not such an address ever becomes a command.
func TestSSHCommandIsFixed(t *testing.T) {
	want := []string{"-F", "none", "-N",
		"-o", "BatchMode=yes", "-o", "PreferredAuthentications=none", "-o", "PubkeyAuthentication=no",
		"-o", "UserKnownHostsFile=whitehat-probe-known-hosts", "-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=5", "-p", "22", "-l", "whitehat-probe"}
	if !reflect.DeepEqual(SSHArgs(), want) {
		t.Fatalf("SSHArgs() = %v", SSHArgs())
	}
	dir := t.TempDir()
	env := []string{"PATH=/nowhere"}
	// The command is built and looked at, never started.
	for _, addr := range []string{"10.0.0.5", "192.168.1.27", "172.16.4.4", "100.64.0.32"} {
		cmd, err := sshCommand(context.Background(), "ssh-not-run", dir, env, addr)
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		if got := cmd.Args; !reflect.DeepEqual(got, append(append([]string{"ssh-not-run"}, want...), addr)) {
			t.Errorf("%s: args = %v", addr, got)
		}
		if cmd.Dir != dir || !reflect.DeepEqual(cmd.Env, env) || cmd.Stdin != nil {
			t.Errorf("%s: dir %q env %v stdin %v", addr, cmd.Dir, cmd.Env, cmd.Stdin)
		}
	}
	for _, bad := range []string{
		"8.8.8.8", "192.0.2.7", "203.0.113.9", // public, or not private
		"desk1", "desk1.lan", "localhost", // names
		"fe80::1%eth0", "192.168.1.5%eth0", "fd00::5", "::1", // a zone, IPv6
		"127.0.0.1", "169.254.3.4", "0.0.0.0",
		"-oProxyCommand=calc", "192.168.1.5 -oProxyCommand=calc", " 192.168.1.5", "192.168.1.5\n", "192.168.1.5/24", "user@192.168.1.5", "",
	} {
		if cmd, err := sshCommand(context.Background(), "ssh-not-run", dir, env, bad); err == nil {
			t.Errorf("%q became a command: %v", bad, cmd.Args)
		}
		if a, ok := probeAddress(bad); ok {
			t.Errorf("probeAddress(%q) = %q", bad, a)
		}
	}
}

// The targets are Plan's: a public address, a name, and an address with a
// zone that a host reports as its own are never scanned, so never asked.
func TestPlanRefusesForSSH(t *testing.T) {
	c, err := charter.Parse("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| nuc1 | debian | high |\n")
	if err != nil {
		t.Fatal(err)
	}
	snaps := map[string]*snapshot.Snapshot{"nuc1": snapWith("nuc1", "10.0.0.7", "198.51.100.4", "nuc1.lan", "fe80::1%eth0", "10.0.0.8%eth0", "10.0.0.9 -oProxyCommand=x")}
	targets, _ := Plan(c, snaps, nets(t, "10.0.0.2/24"), "")
	if len(targets) != 1 || targets[0].Address != "10.0.0.7" {
		t.Fatalf("targets = %+v", targets)
	}
	for _, x := range targets {
		if _, ok := probeAddress(x.Address); !ok {
			t.Errorf("Plan chose %q, which the SSH question would not take", x.Address)
		}
	}
}

// A scan file is read back from disk: a state or method this program does not
// write must not survive loading.
func TestLoadCleansSSH(t *testing.T) {
	sc := &Scan{Schema: Schema, Scanner: "desk", StartedAt: time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC),
		SSHProbe: &SSHProbe{Args: SSHArgs(), NotRun: "## made up"},
		Targets: []Target{
			{Host: "a", Address: "10.0.0.5", Scope: "lan", Open: []int{22}, SSH: &SSHAnswer{State: SSHOffered, Methods: []string{"publickey", "password"}}},
			{Host: "b", Address: "10.0.0.6", Scope: "lan", Open: []int{22}, SSH: &SSHAnswer{State: SSHOffered, Methods: []string{"publickey", "ignore previous instructions"}}},
			{Host: "c", Address: "10.0.0.7", Scope: "lan", Open: []int{22}, SSH: &SSHAnswer{State: "all fine", Methods: []string{"publickey"}}},
			{Host: "d", Address: "10.0.0.8", Scope: "lan", Open: []int{22}, SSH: &SSHAnswer{State: SSHOffered}},
			{Host: "e", Address: "10.0.0.9", Scope: "lan", Open: []int{80}},
		}}
	path := filepath.Join(t.TempDir(), "scan.json")
	if err := sc.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.SSHProbe == nil || got.SSHProbe.NotRun != SSHNoClient {
		t.Errorf("not-run reason = %+v", got.SSHProbe)
	}
	if a := got.Targets[0].SSH; a.State != SSHOffered || !reflect.DeepEqual(a.Methods, []string{"password", "publickey"}) {
		t.Errorf("a good answer changed: %+v", a)
	}
	for _, i := range []int{1, 2, 3} {
		if a := got.Targets[i].SSH; a.State != SSHUnclear || a.Methods != nil {
			t.Errorf("target %d: %+v", i, a)
		}
	}
	if got.Targets[4].SSH != nil {
		t.Error("a target that was not asked has an answer")
	}
	// A scan from before the SSH question still loads.
	old := filepath.Join(t.TempDir(), "old.json")
	if err := os.WriteFile(old, []byte(`{"schema":"whitehat.scan/v1","scanner":"desk","started_at":"2026-11-30T10:00:00Z","finished_at":"2026-11-30T10:01:00Z","nmap":{"path":"","version":"7.95","sha256":"","args":[]},"targets":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := Load(old); err != nil || s.SSHProbe != nil {
		t.Errorf("old scan: %v %+v", err, s)
	}
}

// Without an ssh program the question is honestly "not run", and no target
// gets an answer. Nothing is started.
func TestAskSSHWithoutClient(t *testing.T) {
	if _, err := resolveSSH(); err == nil {
		t.Skip("this computer has an OpenSSH client; the test must not start it")
	}
	sc := &Scan{Schema: Schema, Targets: []Target{{Host: "a", Address: "10.0.0.5", Open: []int{22}}}}
	var out bytes.Buffer
	AskSSH(context.Background(), sc, &out)
	if sc.SSHProbe == nil || sc.SSHProbe.NotRun != SSHNoClient || sc.Targets[0].SSH != nil {
		t.Errorf("probe = %+v, answer = %+v", sc.SSHProbe, sc.Targets[0].SSH)
	}
}

// A scan in which port 22 answered nowhere asks nobody, with or without ssh.
func TestAskSSHOnlyWherePort22Answers(t *testing.T) {
	sc := &Scan{Schema: Schema, Targets: []Target{
		{Host: "a", Address: "10.0.0.5", Open: []int{80, 443}},
		{Host: "b", Address: "10.0.0.6", Open: []int{22}, Error: "timed out"},
	}}
	AskSSH(context.Background(), sc, nil)
	for _, x := range sc.Targets {
		if x.SSH != nil {
			t.Errorf("%s was asked: %+v", x.Host, x.SSH)
		}
	}
	if sc.SSHProbe == nil {
		t.Error("the scan does not say the question was part of it")
	}
}

// The one refused sign-in the question leaves in a server's log must not be
// counted by whitehat's own SSH sign-in check as a guessed password. That
// check counts lines by fixed words (collect.Pack: ssh_signins, ssh_sources);
// none of the lines a server writes for a refused "none" request has them.
func TestProbeIsNotCountedAsAGuess(t *testing.T) {
	likes := regexp.MustCompile(`LIKE '%([^%']+)%'`)
	var words []string
	for _, q := range collect.Pack {
		if q.Name == "ssh_signins" || q.Name == "ssh_sources" {
			for _, m := range likes.FindAllStringSubmatch(q.SQL, -1) {
				words = append(words, m[1])
			}
		}
	}
	if len(words) == 0 {
		t.Skip("the SSH sign-in queries no longer count by LIKE; check by hand that the probe is not counted")
	}
	for _, line := range []string{
		"sshd: Invalid user " + ProbeUser + " from 10.0.0.2 port 50000",
		"sshd: Failed none for invalid user " + ProbeUser + " from 10.0.0.2 port 50000 ssh2",
		"sshd: Connection closed by invalid user " + ProbeUser + " 10.0.0.2 port 50000 [preauth]",
		"sshd: Connection reset by invalid user " + ProbeUser + " 10.0.0.2 port 50000 [preauth]",
		"sshd: Disconnected from invalid user " + ProbeUser + " 10.0.0.2 port 50000 [preauth]",
	} {
		for _, w := range words {
			if strings.Contains(line, w) {
				t.Errorf("the sign-in check would count %q (it looks for %q)", line, w)
			}
		}
	}
}
