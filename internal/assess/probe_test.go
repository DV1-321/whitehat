package assess

import (
	"context"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/scan"
	"whitehat/internal/snapshot"
)

const probeCharter = "---\nenvironment: t\n---\n## Hosts\n| host | os | criticality | address |\n|---|---|---|---|\n" +
	"| win1 | windows | high | |\n| lin1 | debian | critical | |\n| mac1 | macos | medium | |\n| cam1 | android | low | 10.0.0.60 |\n" +
	"## Expected listeners\n| host | port | proto | bind |\n|---|---|---|---|\n| win1 | 22 | tcp | lan |\n| lin1 | 22 | tcp | lan |\n| lin1 | 8443 | tcp | tailnet |\n"

// probeRun builds a run the way Run does, without running the other checks,
// because the two checks in probe.go are not yet called from Run.
func probeRun(t *testing.T, sc *scan.Scan, snaps map[string]*snapshot.Snapshot) *run {
	t.Helper()
	c, err := charter.Parse(probeCharter)
	if err != nil {
		t.Fatal(err)
	}
	if snaps == nil {
		snaps = map[string]*snapshot.Snapshot{}
	}
	r := &run{in: Input{Charter: c, Snapshots: snaps, Scan: sc, Now: Now, Feeds: &feeds.Data{OSVZips: map[string]string{}, Metas: map[string]feeds.Meta{}}},
		ctx: context.Background(),
		res: &Result{Evidence: map[string]Evidence{}, Hosts: map[string]*HostView{}, Notes: map[string]*CVENote{}}}
	r.evidenceCharter()
	return r
}

func probeHost(t *testing.T, r *run, name string) charter.Host {
	t.Helper()
	h, ok := r.in.Charter.Host(name)
	if !ok {
		t.Fatalf("no host %s", name)
	}
	return h
}

func probeSnap(host, platform string, tables map[string][]map[string]string) *snapshot.Snapshot {
	s := &snapshot.Snapshot{Host: host, Platform: platform, CollectedAt: Now.Add(-time.Hour), Tables: map[string]snapshot.Table{}}
	for name, rows := range tables {
		setRows(s, name, rows)
	}
	return s
}

var sshdRow = []map[string]string{{"port": "22", "protocol": "6", "process": "sshd", "address": "0.0.0.0"}}

func probeScan(targets ...scan.Target) *scan.Scan {
	return &scan.Scan{Schema: scan.Schema, Scanner: "desk\n## x", StartedAt: Now.Add(-time.Hour), Nmap: scan.Tool{Version: "7.95"},
		SSHProbe: &scan.SSHProbe{Args: scan.SSHArgs()}, Targets: targets}
}

func offered(methods ...string) *scan.SSHAnswer {
	return &scan.SSHAnswer{State: scan.SSHOffered, Methods: methods}
}

func probeFinding(r *run, key string) *Finding {
	for i, f := range r.res.Findings {
		if f.Key == key {
			return &r.res.Findings[i]
		}
	}
	return nil
}

// S5: pass, fail and every "not checked".
func TestSSHProbe(t *testing.T) {
	const name = "SSH methods offered"
	lin := func() map[string]*snapshot.Snapshot {
		return map[string]*snapshot.Snapshot{"lin1": probeSnap("lin1", "linux", map[string][]map[string]string{"listening_ports": sshdRow})}
	}
	target := func(a *scan.SSHAnswer) scan.Target {
		return scan.Target{Host: "lin1", Address: "10.0.0.7", Scope: "lan", Open: []int{22}, SSH: a}
	}
	judge := func(sc *scan.Scan) *run {
		r := probeRun(t, sc, lin())
		r.sshProbe(probeHost(t, r, "lin1"), r.in.Snapshots["lin1"])
		return r
	}

	// Keys only: pass, and no finding.
	r := judge(probeScan(target(offered("publickey"))))
	if c := checkOf(t, r.res, "lin1", name); c.Status != "pass" || !strings.Contains(c.Note, "publickey") || strings.Contains(c.Note, "\n") {
		t.Errorf("keys only: %s (%s)", c.Status, c.Note)
	}
	if len(r.res.Findings) != 0 {
		t.Errorf("keys only made findings: %+v", r.res.Findings)
	}
	if o := r.sshOffers("lin1"); !o.Asked || o.Password || o.Keyboard || strings.Join(o.Methods, ",") != "publickey" {
		t.Errorf("offer = %+v", o)
	}

	// A password is offered: one medium finding that cites the scan and a STIG rule.
	r = judge(probeScan(target(offered("publickey", "password", "keyboard-interactive"))))
	if c := checkOf(t, r.res, "lin1", name); c.Status != "fail" {
		t.Errorf("password: %s (%s)", c.Status, c.Note)
	}
	f := probeFinding(r, "ssh/lin1/offers-password")
	if f == nil || f.Severity != "medium" || !strings.Contains(f.Detail, "keyboard-interactive") || !strings.Contains(f.Recommendation, "KbdInteractiveAuthentication no") {
		t.Fatalf("password finding: %+v", f)
	}
	if strings.Contains(f.Title+f.Detail, "\n## x") {
		t.Error("the scanner name was not cleaned")
	}
	stig := false
	for _, id := range f.Evidence {
		stig = stig || id == "rule:hardening-S5"
	}
	if !stig {
		t.Errorf("no STIG rule in the evidence: %v", f.Evidence)
	}
	if o := r.sshOffers("lin1"); !o.Asked || !o.Password || !o.Keyboard {
		t.Errorf("offer = %+v", o)
	}

	// keyboard-interactive without password: reported, lower, and not called a password.
	r = judge(probeScan(target(offered("publickey", "keyboard-interactive"))))
	if f := probeFinding(r, "ssh/lin1/offers-keyboard-interactive"); f == nil || f.Severity != "low" || probeFinding(r, "ssh/lin1/offers-password") != nil {
		t.Errorf("keyboard-interactive: %+v", r.res.Findings)
	}

	// Set against the host's own files (S2), which are judged first.
	withFiles := func(sc *scan.Scan, lines ...string) *run {
		snaps := lin()
		snaps["lin1"].Tables["update_log"] = snapshot.Table{}
		setRows(snaps["lin1"], "sshd_config", cfg(lines...))
		r := probeRun(t, sc, snaps)
		r.sshdSettings(probeHost(t, r, "lin1"), snaps["lin1"])
		r.sshProbe(probeHost(t, r, "lin1"), snaps["lin1"])
		return r
	}
	kbdOnly := probeScan(target(offered("publickey", "keyboard-interactive")))
	// The files say UsePAM no: nothing stands behind keyboard-interactive.
	r = withFiles(kbdOnly, "passwordauthentication=no sshd_config", "usepam=no sshd_config")
	if c := checkOf(t, r.res, "lin1", name); c.Status != "pass" || !strings.Contains(c.Note, "UsePAM no") || probeFinding(r, "ssh/lin1/offers-keyboard-interactive") != nil {
		t.Errorf("keyboard-interactive with UsePAM no: %s (%s) %+v", c.Status, c.Note, r.res.Findings)
	}
	// The files already say a password gets in that way: confirmed, not said twice.
	r = withFiles(kbdOnly, "passwordauthentication=no sshd_config", "usepam=yes sshd_config")
	if c := checkOf(t, r.res, "lin1", name); c.Status != "fail" || !strings.Contains(c.Note, "confirms") || probeFinding(r, "ssh/lin1/offers-keyboard-interactive") != nil || probeFinding(r, "ssh/lin1/password-setting") == nil {
		t.Errorf("keyboard-interactive the files already report: %s (%s) %+v", c.Status, c.Note, r.res.Findings)
	}
	r = withFiles(probeScan(target(offered("publickey", "password", "keyboard-interactive"))), "passwordauthentication=yes sshd_config")
	if c := checkOf(t, r.res, "lin1", name); c.Status != "fail" || !strings.Contains(c.Note, "confirms") || probeFinding(r, "ssh/lin1/offers-password") != nil || probeFinding(r, "ssh/lin1/password-setting") == nil {
		t.Errorf("a password the files already report: %s (%s) %+v", c.Status, c.Note, r.res.Findings)
	}
	// The files say it is off, with PAM, and the server offers it: a contradiction.
	r = withFiles(kbdOnly, "passwordauthentication=no sshd_config", "kbdinteractiveauthentication=no sshd_config", "usepam=yes sshd_config")
	if f := probeFinding(r, "ssh/lin1/offers-keyboard-interactive"); f == nil || f.Severity != "medium" || f.Facts["contradicts_files"] != "yes" || !strings.Contains(f.Title, "though its files say it does not") {
		t.Errorf("keyboard-interactive against the files: %+v", f)
	}
	r = withFiles(probeScan(target(offered("publickey", "password"))), "passwordauthentication=no sshd_config", "kbdinteractiveauthentication=no sshd_config", "usepam=yes sshd_config")
	if f := probeFinding(r, "ssh/lin1/offers-password"); f == nil || f.Facts["contradicts_files"] != "yes" {
		t.Errorf("a password against the files: %+v", f)
	}

	// One address offers a password, the other does not: the host fails.
	r = judge(probeScan(target(offered("publickey")), scan.Target{Host: "lin1", Address: "100.64.0.7", Scope: "tailnet", Open: []int{22}, SSH: offered("password", "publickey")}))
	if probeFinding(r, "ssh/lin1/offers-password") == nil {
		t.Error("a password offered on one of two addresses was not reported")
	}

	// Not checked, each with its reason.
	old := probeScan(target(offered("password")))
	old.StartedAt = Now.AddDate(0, 0, -60)
	noQuestion := probeScan(target(nil))
	noQuestion.SSHProbe = nil
	noClient := probeScan(target(nil))
	noClient.SSHProbe.NotRun = scan.SSHNoClient
	for _, c := range []struct {
		why  string
		sc   *scan.Scan
		want string
	}{
		{"no scan", nil, "no network scan has been taken"},
		{"old scan", old, "60 days old"},
		{"scan without the question", noQuestion, "did not ask the SSH servers"},
		{"no ssh program", noClient, "not installed"},
		{"not reached", probeScan(target(&scan.SSHAnswer{State: scan.SSHUnreached})), "could not connect"},
		{"not understood", probeScan(target(&scan.SSHAnswer{State: scan.SSHUnclear})), "not understood"},
		{"a state this program does not write", probeScan(target(&scan.SSHAnswer{State: "fine", Methods: []string{"publickey"}})), "not understood"},
		{"a method this program does not write", probeScan(target(&scan.SSHAnswer{State: scan.SSHOffered, Methods: []string{"## heading"}})), "not understood"},
		{"port 22 closed", probeScan(scan.Target{Host: "lin1", Address: "10.0.0.7", Scope: "lan", Open: []int{80}}), "port 22 did not answer"},
		{"host not scanned", probeScan(scan.Target{Host: "win1", Address: "10.0.0.8", Scope: "lan", Open: []int{22}, SSH: offered("password")}), "not scanned"},
	} {
		r := judge(c.sc)
		if got := checkOf(t, r.res, "lin1", name); got.Status != "skip" || !strings.Contains(got.Note, c.want) {
			t.Errorf("%s: %s (%s)", c.why, got.Status, got.Note)
		}
		if len(r.res.Findings) != 0 {
			t.Errorf("%s: findings %+v", c.why, r.res.Findings)
		}
		if o := r.sshOffers("lin1"); o.Asked || o.Password || o.Why == "" {
			t.Errorf("%s: offer = %+v", c.why, o)
		}
	}

	// A host with no SSH server, in its inventory or in the scan, is not judged at all.
	r = probeRun(t, probeScan(scan.Target{Host: "win1", Address: "10.0.0.8", Scope: "lan", Open: []int{445}}), nil)
	r.sshProbe(probeHost(t, r, "win1"), probeSnap("win1", "windows", map[string][]map[string]string{"listening_ports": {{"port": "445", "protocol": "6", "process": "System"}}}))
	if len(r.res.Checks) != 0 {
		t.Errorf("a host without SSH was judged: %+v", r.res.Checks)
	}

	// A host without a collector is asked like any other.
	r = probeRun(t, probeScan(scan.Target{Host: "cam1", Address: "10.0.0.60", Scope: "lan", Open: []int{22}, SSH: offered("password")}), nil)
	r.sshProbe(probeHost(t, r, "cam1"), &snapshot.Snapshot{})
	if probeFinding(r, "ssh/cam1/offers-password") == nil {
		t.Error("a host without a collector was not judged")
	}

	// Where the host's own log already showed that passwords are taken, the
	// probe confirms it in the check and adds no second finding.
	r = probeRun(t, probeScan(scan.Target{Host: "win1", Address: "10.0.0.8", Scope: "lan", Open: []int{22}, SSH: offered("password", "publickey")}), nil)
	s := probeSnap("win1", "windows", map[string][]map[string]string{"listening_ports": sshdRow,
		"ssh_signins": {{"kind": "password-failed", "n": "3", "last": "2026-11-30T09:00:00Z"}}, "ssh_sources": nil})
	r.in.Snapshots["win1"] = s
	r.sshAccess(probeHost(t, r, "win1"), s)
	r.sshProbe(probeHost(t, r, "win1"), s)
	if probeFinding(r, "ssh/win1/passwords") == nil || probeFinding(r, "ssh/win1/offers-password") != nil {
		t.Errorf("findings: %+v", r.res.Findings)
	}
	if c := checkOf(t, r.res, "win1", name); c.Status != "fail" || !strings.Contains(c.Note, "confirms") {
		t.Errorf("check: %s (%s)", c.Status, c.Note)
	}
}

// F6: pass, fail and every "not checked".
func TestFirewallOutside(t *testing.T) {
	const name = "firewall seen from outside"
	win := func(public string) *snapshot.Snapshot {
		return probeSnap("win1", "windows", map[string][]map[string]string{"firewall_profiles": profileRows(public)})
	}
	lin := func(policy string) *snapshot.Snapshot {
		return probeSnap("lin1", "linux", map[string][]map[string]string{"iptables": {{"chain": "INPUT", "policy": policy, "target": "ACCEPT"}, {"chain": "FORWARD", "policy": "DROP"}}})
	}
	judge := func(sc *scan.Scan, s *snapshot.Snapshot) *run {
		r := probeRun(t, sc, map[string]*snapshot.Snapshot{s.Host: s})
		h := probeHost(t, r, s.Host)
		switch s.Platform { // the firewall check runs first, as in Run
		case "windows":
			r.windowsFirewall(h, s)
		case "linux":
			r.linuxFirewall(h, s)
		}
		r.firewallOutside(h, s)
		return r
	}
	winTarget := func(open ...int) scan.Target {
		return scan.Target{Host: "win1", Address: "10.0.0.8", Scope: "lan", Open: open}
	}
	linTarget := func(open ...int) scan.Target {
		return scan.Target{Host: "lin1", Address: "10.0.0.7", Scope: "lan", Open: open}
	}

	// Windows says it blocks, and only the listed port answers: pass.
	r := judge(probeScan(winTarget(22)), win("1"))
	if c := checkOf(t, r.res, "win1", name); c.Status != "pass" {
		t.Errorf("windows pass: %s (%s)", c.Status, c.Note)
	}
	if len(r.res.Findings) != 0 {
		t.Errorf("findings: %+v", r.res.Findings)
	}

	// Windows says it blocks, and an unlisted port answers: a medium finding,
	// with no fix attached (report only).
	r = judge(probeScan(winTarget(22, 445, 3389)), win("1"))
	if c := checkOf(t, r.res, "win1", name); c.Status != "fail" {
		t.Errorf("windows fail: %s (%s)", c.Status, c.Note)
	}
	f := probeFinding(r, "firewall-outside/win1")
	if f == nil || f.Severity != "medium" || !strings.Contains(f.Detail, "445/tcp") || !strings.Contains(f.Detail, "3389/tcp") || strings.Contains(f.Detail, "22/tcp") {
		t.Fatalf("finding: %+v", f)
	}
	if len(f.Fixes) != 0 {
		t.Errorf("a report-only finding names fixes: %v", f.Fixes)
	}
	if strings.Contains(f.Title+f.Detail, "\n## x") {
		t.Error("the scanner name was not cleaned")
	}
	if !strings.Contains(strings.Join(f.Evidence, " "), "rule:hardening-F6") {
		t.Errorf("evidence: %v", f.Evidence)
	}

	// Linux: INPUT policy DROP and an unlisted port. 8443 is listed for the
	// tailnet only, so over the local network it is unlisted too.
	r = judge(probeScan(linTarget(22, 8443)), lin("DROP"))
	f = probeFinding(r, "firewall-outside/lin1")
	if f == nil || f.Severity != "medium" || !strings.Contains(f.Detail, "8443/tcp") || !strings.Contains(strings.Join(f.Evidence, " "), "rule:hardening-F6") {
		t.Fatalf("linux finding: %+v", f)
	}
	r = judge(probeScan(linTarget(22)), lin("DROP"))
	if c := checkOf(t, r.res, "lin1", name); c.Status != "pass" {
		t.Errorf("linux pass: %s (%s)", c.Status, c.Note)
	}

	// Not checked, each with its reason, and never a finding.
	old := probeScan(winTarget(445))
	old.StartedAt = Now.AddDate(0, 0, -60)
	self := probeScan(winTarget(445))
	self.Scanner = "WIN1.lan"
	// The charter calls the host win1; its computer name is another.
	renamed := probeScan(winTarget(445))
	renamed.Scanner = "desktop-7"
	named := win("1")
	setRows(named, "system_info", []map[string]string{{"hostname": "DESKTOP-7"}})
	failed := winTarget(445)
	failed.Error = "timed out"
	for _, c := range []struct {
		why  string
		sc   *scan.Scan
		s    *snapshot.Snapshot
		want string
	}{
		{"no scan", nil, win("1"), "no network scan has been taken"},
		{"old scan", old, win("1"), "60 days old"},
		{"scan from the host itself", self, win("1"), "from win1 itself"},
		{"scan from the host itself, under its computer name", renamed, named, "from win1 itself"},
		{"the host says its firewall is off", probeScan(winTarget(445)), win("0"), "itself reports"},
		{"no firewall settings in the inventory", probeScan(winTarget(445)), probeSnap("win1", "windows", nil), "no firewall settings"},
		{"settings that could not be read", probeScan(winTarget(445)), probeSnap("win1", "windows", map[string][]map[string]string{"firewall_profiles": nil}), "could not be read"},
		{"INPUT policy ACCEPT", probeScan(linTarget(8443)), lin("ACCEPT"), "ACCEPT"},
		{"no INPUT policy (nftables)", probeScan(linTarget(8443)), probeSnap("lin1", "linux", map[string][]map[string]string{"iptables": nil}), "not in its inventory"},
		{"no iptables table", probeScan(linTarget(8443)), probeSnap("lin1", "linux", nil), "no iptables table"},
		{"a Mac", probeScan(scan.Target{Host: "mac1", Address: "10.0.0.9", Scope: "lan", Open: []int{5000}}), probeSnap("mac1", "darwin", nil), "not read on darwin"},
		{"host not scanned", probeScan(linTarget(8443)), win("1"), "no address of win1"},
		{"the scan of the host failed", probeScan(failed), win("1"), "no address of win1"},
		{"tailnet only", probeScan(scan.Target{Host: "win1", Address: "100.64.0.8", Scope: "tailnet", Open: []int{445}}), win("1"), "Tailscale"},
	} {
		r := judge(c.sc, c.s)
		if got := checkOf(t, r.res, c.s.Host, name); got.Status != "skip" || !strings.Contains(got.Note, c.want) {
			t.Errorf("%s: %s (%s)", c.why, got.Status, got.Note)
		}
		if probeFinding(r, "firewall-outside/"+c.s.Host) != nil {
			t.Errorf("%s: a finding was made", c.why)
		}
	}

	// A tailnet address that answers does not count against the firewall's default.
	r = judge(probeScan(winTarget(22), scan.Target{Host: "win1", Address: "100.64.0.8", Scope: "tailnet", Open: []int{445}}), win("1"))
	if c := checkOf(t, r.res, "win1", name); c.Status != "pass" {
		t.Errorf("lan clean, tailnet open: %s (%s)", c.Status, c.Note)
	}
}

// Together with the outside view, the firewall finding names the ports once
// and points at the other finding for what they are.
func TestFirewallOutsideDefersToOutsideView(t *testing.T) {
	s := probeSnap("win1", "windows", map[string][]map[string]string{"firewall_profiles": profileRows("1")})
	r := probeRun(t, probeScan(scan.Target{Host: "win1", Address: "10.0.0.8", Scope: "lan", Open: []int{22, 3389}}), map[string]*snapshot.Snapshot{"win1": s})
	h := probeHost(t, r, "win1")
	r.windowsFirewall(h, s)
	r.outside(h, s, &HostView{})
	r.firewallOutside(h, s)
	out, fw := probeFinding(r, "outside/win1"), probeFinding(r, "firewall-outside/win1")
	if out == nil || fw == nil {
		t.Fatalf("findings: %+v", r.res.Findings)
	}
	if !strings.Contains(fw.Detail, "finding about the outside view") || strings.Contains(fw.Detail, "Remote Desktop") {
		t.Errorf("the firewall finding repeats the outside view:\n%s", fw.Detail)
	}
}
