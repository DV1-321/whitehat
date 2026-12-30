package assess

import (
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// hardRun assesses the synthetic lab after changing one host's row in the
// charter and its newest inventory.
func hardRun(t *testing.T, host string, row func(h *charter.Host), change func(s *snapshot.Snapshot)) *Result {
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
	for i := range c.Hosts {
		if c.Hosts[i].Name == host && row != nil {
			row(&c.Hosts[i])
		}
	}
	if change != nil {
		change(snaps[host])
	}
	return Run(Input{Charter: c, Snapshots: snaps, Now: Now})
}

// debian turns the lab's Proxmox host into a plain Debian machine with the
// given role.
func debian(role string) (func(h *charter.Host), func(s *snapshot.Snapshot)) {
	return func(h *charter.Host) { h.OS, h.Role, h.Criticality = "debian", role, "medium" },
		func(s *snapshot.Snapshot) {
			var keep []map[string]string
			for _, p := range s.Rows("deb_packages") {
				if p["name"] != "pve-manager" {
					keep = append(keep, p)
				}
			}
			setRows(s, "deb_packages", keep)
		}
}

// cfg writes rows the way the collector writes them for a config file, from
// lines like "passwordauthentication=yes@some 50-cloud-init.conf": the same
// short form the collector's own tests compare against.
func cfg(lines ...string) []map[string]string {
	rows := []map[string]string{}
	for i, l := range lines {
		// The file is the last word: a value of AuthenticationMethods has spaces.
		kv, file := l, ""
		if i := strings.LastIndex(l, " "); i >= 0 {
			kv, file = l[:i], l[i+1:]
		}
		k, v, _ := strings.Cut(kv, "=")
		v, m, _ := strings.Cut(v, "@")
		switch {
		case file == "sshd_config" || file == "sshd_config.d":
			file = "/etc/ssh/" + file
		case file == "ufw":
			file = "/etc/default/ufw"
		case strings.HasSuffix(file, ".conf"):
			file = "/etc/ssh/sshd_config.d/" + file
		default:
			file = "/etc/apt/apt.conf.d/" + file
		}
		rows = append(rows, map[string]string{"seq": strconv.Itoa(i + 1), "file": file, "keyword": k, "value": v, "match": m})
	}
	return rows
}

func statusOf(r *Result, host, name string) string {
	for _, c := range r.Checks {
		if c.Host == host && c.Name == name {
			return c.Status
		}
	}
	return "none"
}

func noteOf(r *Result, host, name string) string {
	for _, c := range r.Checks {
		if c.Host == host && c.Name == name {
			return c.Note
		}
	}
	return ""
}

func byKey(r *Result) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range r.Findings {
		out[f.Key] = f
	}
	return out
}

// hardSeen collects every finding the hardening tests produce, for
// TestHardeningFindingsNameARule.
var hardSeen = map[string]bool{}

// ruled checks what every finding of a hardening check must have: the rule it
// rests on, in one of the three allowed forms, the table it read, and no fix.
func ruled(t *testing.T, r *Result) {
	t.Helper()
	for _, f := range r.Findings {
		id := f.Facts["hardening_check"]
		if id == "" {
			continue
		}
		hardSeen[id] = true
		rule, snap := "", false
		for _, e := range f.Evidence {
			if e == "rule:hardening-"+id {
				rule = r.Evidence[e].Summary
			}
			snap = snap || strings.HasPrefix(e, "snap:"+f.Host+":")
		}
		if !strings.Contains(rule, "DISA STIG ") && !strings.Contains(rule, "NIST ") && !strings.Contains(rule, "no DISA STIG rule; the closest is ") {
			t.Errorf("%s (%s) names no rule: %q", f.Key, id, rule)
		}
		if !snap {
			t.Errorf("%s names no table of the inventory: %v", f.Key, f.Evidence)
		}
		if len(f.Fixes) != 0 {
			t.Errorf("%s names a fix, and a hardening check only reports: %v", f.Key, f.Fixes)
		}
	}
}

// Every rule in the table is a STIG ID, a named NIST rule, or an explicit
// "none" with the closest rule named.
func TestHardeningRuleTable(t *testing.T) {
	stig := regexp.MustCompile(`^(?:[A-Z]{4}-\d\d|WN11-00|RHEL-09|APPL-15)-\d{6}$|^WNFWA-\d{6}$`)
	for id, rule := range hardRules {
		forms := 0
		if len(rule.STIG) > 0 {
			forms++
		}
		if rule.NIST != "" {
			forms++
		}
		if rule.Closest != "" {
			forms++
		}
		if forms != 1 || rule.Says == "" || rule.names() == "" {
			t.Errorf("%s: a rule is a STIG ID, a NIST rule or \"none, the closest is\", exactly one: %+v", id, rule)
		}
		for _, s := range rule.STIG {
			if !stig.MatchString(s) {
				t.Errorf("%s: %q is not shaped like a STIG ID", id, s)
			}
		}
	}
	for _, id := range []string{"U2", "U3"} {
		if r := hardRules[id]; len(r.STIG) != 0 || !strings.HasPrefix(r.names(), "no DISA STIG rule; the closest is ") {
			t.Errorf("%s has no STIG ID and must say so: %q", id, r.names())
		}
	}
	if r := hardRules["U4"]; !strings.Contains(r.names(), "NIST") || r.Built {
		t.Errorf("U4: %+v", r)
	}
	for _, id := range []string{"U4"} {
		if hardRules[id].Built {
			t.Errorf("%s is not built here", id)
		}
	}
	if got := hardRules["S4"].names(); got != "DISA STIG UBTU-22-255025 (V2R8), UBTU-24-300031 (V1R6), RHEL-09-255040 (V2R10)" {
		t.Errorf("S4 names %q", got)
	}
	// The checks add findings in one place, which adds the rule and drops fixes.
	files, _ := filepath.Glob("hardening*.go")
	adds := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		adds += strings.Count(string(b), "r.add(")
		if strings.Contains(string(b), "Fixes:") || strings.Contains(string(b), "Fix{") {
			t.Errorf("%s names a fix", f)
		}
	}
	if adds != 1 {
		t.Errorf("hardening findings are added in %d places; the one place is harden", adds)
	}
}

func TestSshdConfigCases(t *testing.T) {
	const host = "pvebox"
	names := []string{checkSSHPasswords, checkSSHRoot, checkSSHUnsafe}
	type want struct {
		status   [3]string // S2, S3, S4
		findings []string  // the ssh/<host>/... findings expected, by their last part
	}
	inc := "include=dropins sshd_config"
	const noPw, pam, noRoot = "passwordauthentication=no sshd_config", "usepam=yes sshd_config", "permitrootlogin=no sshd_config"
	for name, tc := range map[string]struct {
		proxmox bool
		rows    []string
		want    want
	}{
		"first value wins": {rows: []string{inc, "passwordauthentication=yes 50-cloud-init.conf", "passwordauthentication=no 60-later.conf", "passwordauthentication=no sshd_config", "permitrootlogin=no sshd_config"},
			want: want{[3]string{"fail", "pass", "pass"}, []string{"password-setting"}}},
		"drop-in beats main file": {rows: []string{inc, "passwordauthentication=no 10-hard.conf", "permitrootlogin=no 10-hard.conf", "passwordauthentication=yes sshd_config", "permitrootlogin=yes sshd_config"},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"Include after the keyword: the main file is first": {rows: []string{"passwordauthentication=no sshd_config", inc, "passwordauthentication=yes 50-cloud.conf", "permitrootlogin=yes 50-cloud.conf", "permitrootlogin=no sshd_config"},
			want: want{[3]string{"pass", "fail", "pass"}, []string{"root-login"}}},
		"Match block only": {rows: []string{"passwordauthentication=no sshd_config", "permitrootlogin=no sshd_config", "passwordauthentication=yes@some sshd_config", "permitrootlogin=yes@some sshd_config", "permitemptypasswords=yes@some sshd_config"},
			want: want{[3]string{"pass", "pass", "pass"}, []string{"password-match", "root-login-match"}}},
		"Match all holds for everybody": {rows: []string{"passwordauthentication=no sshd_config", "permitrootlogin=no sshd_config", "passwordauthentication=yes@all sshd_config"},
			want: want{[3]string{"fail", "pass", "pass"}, []string{"password-setting"}}},
		"unknown value": {rows: []string{"passwordauthentication=other sshd_config", "permitrootlogin=no sshd_config", "permituserenvironment=other sshd_config"},
			want: want{[3]string{"skip", "pass", "skip"}, nil}},
		"an unknown value that does not decide": {rows: []string{"passwordauthentication=no sshd_config", "passwordauthentication=other sshd_config", "permitrootlogin=no sshd_config"},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"Include elsewhere": {rows: []string{"include=elsewhere sshd_config", "passwordauthentication=no sshd_config", "permitrootlogin=no sshd_config"},
			want: want{[3]string{"skip", "skip", "skip"}, nil}},
		"Include elsewhere from a drop-in": {rows: []string{inc, "include=elsewhere 10-a.conf", "passwordauthentication=no sshd_config"},
			want: want{[3]string{"skip", "skip", "skip"}, nil}},
		"unreadable drop-in": {rows: []string{inc, "problem=unreadable 50-cloud-init.conf", "passwordauthentication=no sshd_config", "permitrootlogin=no sshd_config"},
			want: want{[3]string{"skip", "skip", "skip"}, nil}},
		"unreadable drop-in folder": {rows: []string{inc, "problem=unreadable sshd_config.d", "passwordauthentication=no sshd_config"},
			want: want{[3]string{"skip", "skip", "skip"}, nil}},
		"no sshd_config": {rows: []string{"problem=missing sshd_config"},
			want: want{[3]string{"skip", "skip", "skip"}, nil}},
		"nothing set: OpenSSH's defaults": {rows: nil,
			want: want{[3]string{"fail", "fail", "pass"}, []string{"password-setting", "root-login"}}},
		"prohibit-password off Proxmox": {rows: []string{"passwordauthentication=no sshd_config", "permitrootlogin=prohibit-password sshd_config"},
			want: want{[3]string{"pass", "fail", "pass"}, []string{"root-login"}}},
		"Proxmox prohibit-password": {proxmox: true, rows: []string{"passwordauthentication=no sshd_config", "permitrootlogin=prohibit-password sshd_config"},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"Proxmox, nothing set": {proxmox: true, rows: []string{"passwordauthentication=no sshd_config"},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"Proxmox, root with a password": {proxmox: true, rows: []string{"passwordauthentication=no sshd_config", "permitrootlogin=yes sshd_config"},
			want: want{[3]string{"pass", "fail", "pass"}, []string{"root-login"}}},
		"empty passwords and user environment": {rows: []string{"passwordauthentication=no sshd_config", "permitrootlogin=no sshd_config", "permitemptypasswords=yes 99-test.conf", "permituserenvironment=yes sshd_config"},
			want: want{[3]string{"pass", "pass", "fail"}, []string{"unsafe-settings"}}},
		"one unsafe, the other unknown": {rows: []string{"passwordauthentication=no sshd_config", "permitrootlogin=no sshd_config", "permitemptypasswords=other sshd_config", "permituserenvironment=yes sshd_config"},
			want: want{[3]string{"pass", "pass", "fail"}, []string{"unsafe-settings"}}},
		// When a password alone is enough: the cases tried against a real sshd.
		"Ubuntu's own file: all three set": {rows: []string{noPw, "kbdinteractiveauthentication=no sshd_config", pam, noRoot},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"keyboard-interactive on, with PAM": {rows: []string{noPw, "kbdinteractiveauthentication=yes sshd_config", pam, noRoot},
			want: want{[3]string{"fail", "pass", "pass"}, []string{"password-setting"}}},
		"PAM, and no keyboard-interactive line: its default is yes": {rows: []string{noPw, pam, noRoot},
			want: want{[3]string{"fail", "pass", "pass"}, []string{"password-setting"}}},
		"keyboard-interactive on, without PAM": {rows: []string{noPw, "kbdinteractiveauthentication=yes sshd_config", "usepam=no sshd_config", noRoot},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"the first keyboard-interactive line wins": {rows: []string{inc, "kbdinteractiveauthentication=no 10-hard.conf", noPw, "kbdinteractiveauthentication=yes sshd_config", pam, noRoot},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"passwords on, but a key is the only method": {rows: []string{"passwordauthentication=yes sshd_config", pam, "authenticationmethods=publickey sshd_config", noRoot},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"passwords on, but a key is needed as well": {rows: []string{"passwordauthentication=yes sshd_config", pam, "authenticationmethods=publickey,password sshd_config", noRoot},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"two lists, and the second is a password alone": {rows: []string{"passwordauthentication=yes sshd_config", "authenticationmethods=publickey password sshd_config", noRoot},
			want: want{[3]string{"fail", "pass", "pass"}, []string{"password-setting"}}},
		"the only method is keyboard-interactive through PAM": {rows: []string{noPw, pam, "authenticationmethods=keyboard-interactive sshd_config", noRoot},
			want: want{[3]string{"fail", "pass", "pass"}, []string{"password-setting"}}},
		"a list names a method that is switched off": {rows: []string{noPw, "kbdinteractiveauthentication=no sshd_config", pam, "authenticationmethods=publickey password sshd_config", noRoot},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"a method whitehat does not know": {rows: []string{"passwordauthentication=yes sshd_config", "authenticationmethods=publickey,other sshd_config", noRoot},
			want: want{[3]string{"skip", "pass", "pass"}, nil}},
		"an unknown keyboard-interactive value that cannot matter": {rows: []string{noPw, "kbdinteractiveauthentication=other sshd_config", "usepam=no sshd_config", noRoot},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"an unknown keyboard-interactive value that decides": {rows: []string{noPw, "kbdinteractiveauthentication=other sshd_config", pam, noRoot},
			want: want{[3]string{"skip", "pass", "pass"}, nil}},
		"Match turns keyboard-interactive back on": {rows: []string{noPw, "kbdinteractiveauthentication=no sshd_config", pam, noRoot, "kbdinteractiveauthentication=yes@some sshd_config"},
			want: want{[3]string{"pass", "pass", "pass"}, []string{"password-match"}}},
		"Match lifts the need for a key": {rows: []string{"passwordauthentication=yes sshd_config", "authenticationmethods=publickey sshd_config", noRoot, "authenticationmethods=any@some sshd_config"},
			want: want{[3]string{"pass", "pass", "pass"}, []string{"password-match"}}},
		"Match says passwords, where a key is needed anyway": {rows: []string{noPw, "authenticationmethods=publickey sshd_config", noRoot, "passwordauthentication=yes@some sshd_config"},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"Match turns keyboard-interactive on, without PAM": {rows: []string{noPw, "kbdinteractiveauthentication=no sshd_config", noRoot, "kbdinteractiveauthentication=yes@some sshd_config"},
			want: want{[3]string{"pass", "pass", "pass"}, nil}},
		"a file with a byte order mark": {rows: []string{inc, "problem=byte-order-mark 10-bom.conf", noPw, noRoot},
			want: want{[3]string{"skip", "skip", "skip"}, nil}},
	} {
		row, change := debian("workstation")
		if tc.proxmox {
			row, change = nil, func(*snapshot.Snapshot) {}
		}
		res := hardRun(t, host, row, func(s *snapshot.Snapshot) {
			change(s)
			setRows(s, "sshd_config", cfg(tc.rows...))
		})
		ruled(t, res)
		for i, n := range names {
			if got := statusOf(res, host, n); got != tc.want.status[i] {
				t.Errorf("%s: %s is %s (%s), want %s", name, n, got, noteOf(res, host, n), tc.want.status[i])
			}
			if statusOf(res, host, n) == "skip" && !strings.HasPrefix(noteOf(res, host, n), "not checked: ") {
				t.Errorf("%s: %s does not say why it was not checked: %q", name, n, noteOf(res, host, n))
			}
		}
		var got []string
		for key := range byKey(res) {
			if last := strings.TrimPrefix(key, "ssh/"+host+"/"); last != key && last != "agent-accounts" {
				got = append(got, last)
			}
		}
		if strings.Join(sortedCopy(got), " ") != strings.Join(sortedCopy(tc.want.findings), " ") {
			t.Errorf("%s: findings %v, want %v", name, sortedCopy(got), tc.want.findings)
		}
	}
}

// What the findings say, and the helper another check reads.
func TestSshdFindings(t *testing.T) {
	const host = "pvebox"
	row, change := debian("workstation")
	var snap *snapshot.Snapshot
	res := hardRun(t, host, row, func(s *snapshot.Snapshot) {
		change(s)
		setRows(s, "sshd_config", cfg("include=dropins sshd_config", "passwordauthentication=yes 50-cloud-init.conf", "passwordauthentication=no sshd_config", "permitemptypasswords=yes sshd_config"))
		snap = s
	})
	ruled(t, res)
	f := byKey(res)
	pw := f["ssh/"+host+"/password-setting"]
	if pw.Severity != "medium" || !strings.Contains(pw.Detail, "/etc/ssh/sshd_config.d/50-cloud-init.conf says PasswordAuthentication yes") || !strings.Contains(pw.Detail, "did not ask the server itself") {
		t.Errorf("passwords: %s %q", pw.Severity, pw.Detail)
	}
	if root := f["ssh/"+host+"/root-login"]; root.Severity != "medium" || !strings.Contains(root.Detail, "no file sets PermitRootLogin, and OpenSSH then uses prohibit-password") {
		t.Errorf("root: %s %q", root.Severity, root.Detail)
	}
	if un := f["ssh/"+host+"/unsafe-settings"]; un.Severity != "high" || !strings.Contains(un.Detail, "PermitEmptyPasswords yes") {
		t.Errorf("unsafe: %s %q", un.Severity, un.Detail)
	}
	if answer, why := sshdPasswords(snap); answer != "yes" || why != "" {
		t.Errorf("sshdPasswords = %q, %q", answer, why)
	}
	setRows(snap, "sshd_config", cfg("passwordauthentication=no sshd_config"))
	if answer, _ := sshdPasswords(snap); answer != "no" {
		t.Errorf("sshdPasswords = %q, want no", answer)
	}
	setRows(snap, "sshd_config", cfg("include=elsewhere sshd_config", "passwordauthentication=no sshd_config"))
	if answer, why := sshdPasswords(snap); answer != "" || !strings.Contains(why, "includes a file outside") {
		t.Errorf("sshdPasswords = %q, %q", answer, why)
	}
	// An inventory from a collector that did not keep UsePAM has no rows for
	// it, and that is not "no file sets it".
	old := snap.Tables["sshd_config"]
	old.Rows, old.Query = cfg("passwordauthentication=no sshd_config"), "the values of PasswordAuthentication, PermitRootLogin"
	snap.Tables["sshd_config"] = old
	if answer, why := sshdPasswords(snap); answer != "" || !strings.Contains(why, "keyboard-interactive") || !strings.Contains(why, "collect again") {
		t.Errorf("sshdPasswords from an older collector = %q, %q", answer, why)
	}
	if a := sshdSetting(snap, "permitrootlogin"); a.Value != "prohibit-password" {
		t.Errorf("an older collector's table no longer answers for PermitRootLogin: %+v", a)
	}
	delete(snap.Tables, "sshd_config")
	if answer, why := sshdPasswords(snap); answer != "" || !strings.Contains(why, "collect again") {
		t.Errorf("sshdPasswords without the table = %q, %q", answer, why)
	}

	// Through keyboard-interactive only: the finding says so and names the
	// setting that stops it.
	res = hardRun(t, host, row, func(s *snapshot.Snapshot) {
		change(s)
		setRows(s, "sshd_config", cfg("passwordauthentication=no sshd_config", "usepam=yes sshd_config"))
	})
	ruled(t, res)
	kbd := byKey(res)["ssh/"+host+"/password-setting"]
	if !strings.Contains(kbd.Title, "keyboard-interactive") || !strings.Contains(kbd.Detail, "/etc/ssh/sshd_config says UsePAM yes") ||
		!strings.Contains(kbd.Detail, "no file sets KbdInteractiveAuthentication, and OpenSSH then uses yes") || !strings.Contains(kbd.Recommendation, "`KbdInteractiveAuthentication no`") ||
		strings.Contains(kbd.Recommendation, "`PasswordAuthentication no`") || kbd.Facts["password_through"] != "keyboard-interactive" {
		t.Errorf("keyboard-interactive: %q %q %q %v", kbd.Title, kbd.Detail, kbd.Recommendation, kbd.Facts)
	}
}

// passwordAlone against what a real sshd did (OpenSSH 9.6 on Ubuntu 24.04).
func TestPasswordAlone(t *testing.T) {
	for _, tc := range []struct{ pa, kbd, pam, methods, want string }{
		{"no", "no", "yes", "any", ""},
		{"no", "yes", "yes", "any", "keyboard-interactive"},
		{"no", "yes", "no", "any", ""},
		{"yes", "yes", "yes", "any", "password keyboard-interactive"},
		{"yes", "yes", "yes", "publickey", ""},
		{"yes", "yes", "yes", "publickey,password", ""},
		{"yes", "no", "yes", "publickey password", "password"},
		{"no", "yes", "yes", "keyboard-interactive", "keyboard-interactive"},
		{"yes", "yes", "yes", "password,keyboard-interactive", "password keyboard-interactive"},
		{"no", "yes", "yes", "password,keyboard-interactive publickey", ""},
		{"yes", "yes", "yes", "hostbased gssapi-with-mic publickey,keyboard-interactive", ""},
	} {
		if got := strings.Join(passwordAlone(tc.pa, tc.kbd, tc.pam, tc.methods), " "); got != tc.want {
			t.Errorf("PasswordAuthentication %s, KbdInteractiveAuthentication %s, UsePAM %s, AuthenticationMethods %s: %q, want %q", tc.pa, tc.kbd, tc.pam, tc.methods, got, tc.want)
		}
	}
}

// The SSH checks run only where an SSH server listens, and say "not checked"
// when the inventory cannot carry an answer.
func TestSshdWhenItApplies(t *testing.T) {
	const host = "pvebox"
	rows := cfg("passwordauthentication=no sshd_config", "permitrootlogin=no sshd_config")
	for name, tc := range map[string]struct {
		change func(s *snapshot.Snapshot)
		want   string
	}{
		"no SSH server": {func(s *snapshot.Snapshot) {
			setRows(s, "sshd_config", rows)
			setRows(s, "listening_ports", []map[string]string{{"port": "8006", "protocol": "6", "address": "0.0.0.0", "process": "pveproxy"}})
		}, "none"},
		"an older collector": {func(s *snapshot.Snapshot) {}, "skip"},
		"without root rights": {func(s *snapshot.Snapshot) {
			setRows(s, "sshd_config", rows)
			s.Warnings = append(s.Warnings, "not-elevated: the collector ran without administrator/root rights")
		}, "skip"},
		"without root rights no program is named behind a port": {func(s *snapshot.Snapshot) {
			setRows(s, "sshd_config", rows)
			setRows(s, "listening_ports", []map[string]string{{"port": "22", "protocol": "6", "address": "0.0.0.0", "process": ""}})
			s.Warnings = append(s.Warnings, "not-elevated: the collector ran without administrator/root rights")
		}, "skip"},
		"an old inventory": {func(s *snapshot.Snapshot) {
			setRows(s, "sshd_config", rows)
			s.CollectedAt = Now.Add(-9 * 24 * time.Hour)
		}, "skip"},
		"no list of ports": {func(s *snapshot.Snapshot) {
			setRows(s, "sshd_config", rows)
			delete(s.Tables, "listening_ports")
		}, "skip"},
		"a table that failed": {func(s *snapshot.Snapshot) {
			s.Tables["sshd_config"] = snapshot.Table{Source: "config-files", Error: "boom"}
		}, "skip"},
		"as it should be": {func(s *snapshot.Snapshot) { setRows(s, "sshd_config", rows) }, "pass"},
	} {
		res := hardRun(t, host, nil, tc.change)
		for _, n := range []string{checkSSHPasswords, checkSSHRoot, checkSSHUnsafe} {
			if got := statusOf(res, host, n); got != tc.want {
				t.Errorf("%s: %s is %s (%s), want %s", name, n, got, noteOf(res, host, n), tc.want)
			}
		}
		for key, f := range byKey(res) {
			if f.Facts["hardening_check"] != "" && strings.HasPrefix(key, "ssh/") {
				t.Errorf("%s: finding %s", name, key)
			}
		}
	}
}

func TestLinuxFirewallDefault(t *testing.T) {
	const host = "pvebox"
	ufwChains := []map[string]string{{"chain": "ufw-user-input", "policy": "", "target": "ACCEPT"}, {"chain": "INPUT", "policy": "DROP", "target": "ufw-before-input"}}
	ufwOpen := []map[string]string{{"chain": "ufw-user-input", "policy": "", "target": "ACCEPT"}, {"chain": "INPUT", "policy": "ACCEPT", "target": "ufw-before-input"}}
	service := func(s *snapshot.Snapshot, id string) {
		setRows(s, "services", append(s.Rows("services"), map[string]string{"id": id, "active_state": "active", "sub_state": "exited"}))
	}
	for name, tc := range map[string]struct {
		change func(s *snapshot.Snapshot)
		want   string
		sev    string
	}{
		"UFW loaded, drops by default": {func(s *snapshot.Snapshot) {
			setRows(s, "iptables", ufwChains)
			setRows(s, "ufw_defaults", cfg("default_input_policy=drop ufw"))
		}, "pass", ""},
		"UFW loaded, lets everything in by default": {func(s *snapshot.Snapshot) {
			setRows(s, "iptables", ufwOpen)
			setRows(s, "ufw_defaults", cfg("default_input_policy=accept ufw"))
		}, "fail", "medium"},
		"UFW service only (rules in nftables), lets everything in": {func(s *snapshot.Snapshot) {
			setRows(s, "iptables", nil)
			service(s, "ufw.service")
			setRows(s, "ufw_defaults", cfg("default_input_policy=accept ufw"))
		}, "fail", "medium"},
		"UFW service only, file says drop: on or off is not known": {func(s *snapshot.Snapshot) {
			setRows(s, "iptables", nil)
			service(s, "ufw.service")
			setRows(s, "ufw_defaults", cfg("default_input_policy=drop ufw"))
		}, "skip", ""},
		"UFW loaded, file says drop, loaded policy says accept": {func(s *snapshot.Snapshot) {
			setRows(s, "iptables", ufwOpen)
			setRows(s, "ufw_defaults", cfg("default_input_policy=reject ufw"))
		}, "skip", ""},
		"UFW loaded, file not read by this collector": {func(s *snapshot.Snapshot) { setRows(s, "iptables", ufwChains) }, "skip", ""},
		"UFW loaded, file unreadable": {func(s *snapshot.Snapshot) {
			setRows(s, "iptables", ufwChains)
			setRows(s, "ufw_defaults", cfg("problem=unreadable ufw"))
		}, "skip", ""},
		"UFW loaded, a value whitehat does not know": {func(s *snapshot.Snapshot) {
			setRows(s, "iptables", ufwChains)
			setRows(s, "ufw_defaults", cfg("default_input_policy=other ufw"))
		}, "skip", ""},
		"UFW loaded, not set": {func(s *snapshot.Snapshot) {
			setRows(s, "iptables", ufwChains)
			setRows(s, "ufw_defaults", cfg("default_input_policy=unset ufw"))
		}, "skip", ""},
		"iptables, policy DROP": {func(s *snapshot.Snapshot) {
			setRows(s, "iptables", []map[string]string{{"chain": "INPUT", "policy": "DROP", "target": "ACCEPT", "dst_port": "22"}})
		}, "pass", ""},
		"iptables, policy ACCEPT and a rule that drops": {func(s *snapshot.Snapshot) {
			setRows(s, "iptables", []map[string]string{{"chain": "INPUT", "policy": "ACCEPT", "target": "ACCEPT", "dst_port": "22"}, {"chain": "INPUT", "policy": "ACCEPT", "target": "DROP"}})
		}, "skip", ""},
		"nftables only": {func(s *snapshot.Snapshot) {
			setRows(s, "iptables", nil)
			service(s, "nftables.service")
		}, "skip", ""},
		"no firewall at all: the firewall check reports it": {func(s *snapshot.Snapshot) { setRows(s, "iptables", nil) }, "skip", ""},
		"rules not collected":                               {func(s *snapshot.Snapshot) {}, "skip", ""},
		"without root rights": {func(s *snapshot.Snapshot) {
			setRows(s, "iptables", ufwChains)
			setRows(s, "ufw_defaults", cfg("default_input_policy=drop ufw"))
			s.Warnings = append(s.Warnings, "not-elevated: x")
		}, "skip", ""},
	} {
		row, change := debian("workstation")
		res := hardRun(t, host, row, func(s *snapshot.Snapshot) { change(s); tc.change(s) })
		ruled(t, res)
		if got := statusOf(res, host, checkFirewallDefault); got != tc.want {
			t.Errorf("%s: %s (%s), want %s", name, got, noteOf(res, host, checkFirewallDefault), tc.want)
		}
		f, found := byKey(res)["firewall/"+host+"/default-incoming"]
		if found != (tc.want == "fail") || found && f.Severity != tc.sev {
			t.Errorf("%s: finding %v, severity %q", name, found, f.Severity)
		}
		if tc.want == "skip" && !strings.HasPrefix(noteOf(res, host, checkFirewallDefault), "not ") {
			t.Errorf("%s: no reason given: %q", name, noteOf(res, host, checkFirewallDefault))
		}
	}
}

const sysRoot = `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion`

func TestWindowsSystemDrive(t *testing.T) {
	const host = "winbox"
	root := func(s *snapshot.Snapshot, dir string) {
		setRows(s, "system_root", []map[string]string{{"key": sysRoot, "name": "SystemRoot", "data": dir}})
	}
	drive := func(s *snapshot.Snapshot, protection, conversion, percent string) {
		setRows(s, "bitlocker", []map[string]string{
			{"drive_letter": "C:", "protection_status": protection, "conversion_status": conversion, "percentage_encrypted": percent},
			{"drive_letter": "S:", "protection_status": "1", "conversion_status": "1", "percentage_encrypted": "100"},
		})
	}
	for name, tc := range map[string]struct {
		role   string
		change func(s *snapshot.Snapshot)
		want   string
		key    string
		sev    string
	}{
		"protected": {"", func(s *snapshot.Snapshot) { root(s, `C:\WINDOWS`) }, "pass", "", ""},
		"encrypted but suspended": {"", func(s *snapshot.Snapshot) {
			root(s, `C:\WINDOWS`)
			drive(s, "0", "1", "100")
		}, "fail", "system-drive-suspended", "medium"},
		"suspended, on a server": {"file server", func(s *snapshot.Snapshot) {
			root(s, `c:\Windows`)
			drive(s, "0", "1", "100")
		}, "fail", "system-drive-suspended", "low"},
		"not encrypted": {"", func(s *snapshot.Snapshot) {
			root(s, `C:\WINDOWS`)
			drive(s, "0", "0", "0")
		}, "fail", "system-drive", "medium"},
		"not encrypted, on a server": {"backup server in the cellar", func(s *snapshot.Snapshot) {
			root(s, `C:\WINDOWS`)
			drive(s, "0", "0", "0")
		}, "fail", "system-drive", "low"},
		"not encrypted, on a laptop that serves media": {"laptop, media server", func(s *snapshot.Snapshot) {
			root(s, `C:\WINDOWS`)
			drive(s, "0", "0", "0")
		}, "fail", "system-drive", "medium"},
		"being encrypted": {"", func(s *snapshot.Snapshot) {
			root(s, `C:\WINDOWS`)
			drive(s, "0", "2", "40")
		}, "fail", "system-drive", "medium"},
		"a state whitehat does not know": {"", func(s *snapshot.Snapshot) {
			root(s, `C:\WINDOWS`)
			drive(s, "2", "1", "100")
		}, "skip", "", ""},
		"an older collector: which drive is not read": {"", func(s *snapshot.Snapshot) {}, "skip", "", ""},
		"the drive could not be read":                 {"", func(s *snapshot.Snapshot) { root(s, `\SystemRoot`) }, "skip", "", ""},
		"BitLocker says nothing about the drive":      {"", func(s *snapshot.Snapshot) { root(s, `D:\Windows`) }, "skip", "", ""},
		"BitLocker state not collected": {"", func(s *snapshot.Snapshot) {
			root(s, `C:\WINDOWS`)
			delete(s.Tables, "bitlocker")
		}, "skip", "", ""},
		"the drive is a crown jewel, judged there": {"", func(s *snapshot.Snapshot) { root(s, `S:\Windows`) }, "skip", "", ""},
		"without administrator rights": {"", func(s *snapshot.Snapshot) {
			root(s, `C:\WINDOWS`)
			s.Warnings = append(s.Warnings, "not-elevated: x")
		}, "skip", "", ""},
	} {
		res := hardRun(t, host, func(h *charter.Host) {
			if tc.role != "" {
				h.Role = tc.role
			}
		}, tc.change)
		ruled(t, res)
		if got := statusOf(res, host, checkSystemDisk); got != tc.want {
			t.Errorf("%s: %s (%s), want %s", name, got, noteOf(res, host, checkSystemDisk), tc.want)
		}
		for _, k := range []string{"system-drive", "system-drive-suspended"} {
			f, found := byKey(res)["encryption/"+host+"/"+k]
			if found != (k == tc.key) || found && f.Severity != tc.sev {
				t.Errorf("%s: finding %s: %v, severity %q, want %q", name, k, found, f.Severity, tc.sev)
			}
		}
	}
}

func TestLinuxRootEncryption(t *testing.T) {
	const host = "pvebox"
	layout := func(dev, alias, fs string, blk, enc []map[string]string) func(s *snapshot.Snapshot) {
		return func(s *snapshot.Snapshot) {
			setRows(s, "root_mount", []map[string]string{{"device": dev, "device_alias": alias, "path": "/", "type": fs}})
			setRows(s, "block_devices", blk)
			setRows(s, "disk_encryption", enc)
		}
	}
	plain := []map[string]string{{"name": "/dev/sda"}, {"name": "/dev/sda1", "parent": "/dev/sda", "type": "vfat"}, {"name": "/dev/sda2", "parent": "/dev/sda", "type": "ext4", "uuid": "u2"}}
	plainEnc := []map[string]string{{"name": "/dev/sda", "encrypted": "0"}, {"name": "/dev/sda2", "encrypted": "0"}}
	luks := []map[string]string{{"name": "/dev/sda"}, {"name": "/dev/sda2", "parent": "/dev/sda", "type": "ext4"}, {"name": "/dev/sda3", "parent": "/dev/sda", "type": "crypto_LUKS"}, {"name": "/dev/dm-0"}, {"name": "/dev/dm-1"}}
	lvmOnLuks := []map[string]string{{"name": "/dev/sda"}, {"name": "/dev/sda2", "parent": "/dev/sda", "type": "ext4"}, {"name": "/dev/sda3", "parent": "/dev/sda", "type": "crypto_LUKS"}, {"name": "/dev/dm-0", "type": "LVM2_member"}, {"name": "/dev/dm-1", "type": "ext4"}}
	// kind adds what the collector read from the kernel about the root volume.
	kind := func(rows []map[string]string, f func(s *snapshot.Snapshot)) func(s *snapshot.Snapshot) {
		return func(s *snapshot.Snapshot) {
			f(s)
			setRows(s, "root_volume", rows)
		}
	}
	lv := func(dev, k string) []map[string]string { return []map[string]string{{"device": dev, "kind": k}} }
	luksEnc := []map[string]string{{"name": "/dev/sda3", "encrypted": "0"}, {"name": "/dev/dm-0", "encrypted": "1", "type": "aes-xts-plain64"}, {"name": "/dev/dm-1", "encrypted": "0"}}
	for name, tc := range map[string]struct {
		role   string // "" leaves the lab's Proxmox hypervisor as it is
		change func(s *snapshot.Snapshot)
		want   string
		sev    string
	}{
		"root is an open LUKS volume":                                         {"workstation", layout("/dev/mapper/cryptroot", "/dev/dm-0", "ext4", luks, luksEnc), "pass", ""},
		"plain partition, no LUKS anywhere":                                   {"workstation", layout("/dev/sda2", "/dev/sda2", "ext4", plain, plainEnc), "fail", "medium"},
		"plain partition, on a server":                                        {"file server", layout("/dev/sda2", "/dev/sda2", "ext4", plain, plainEnc), "fail", "low"},
		"plain partition, on a laptop":                                        {"travel laptop", layout("/dev/sda2", "", "xfs", plain, plainEnc), "fail", "medium"},
		"plain partition, on the hypervisor":                                  {"", layout("/dev/sda2", "/dev/sda2", "ext4", plain, plainEnc), "fail", "low"},
		"plain partition, LUKS holds other data":                              {"workstation", layout("/dev/sda2", "/dev/sda2", "ext4", luks, luksEnc), "fail", "medium"},
		"LVM with no LUKS anywhere":                                           {"workstation", layout("/dev/mapper/vg-root", "/dev/dm-0", "ext4", append([]map[string]string{{"name": "/dev/dm-0"}}, plain...), plainEnc), "fail", "medium"},
		"LVM, and a LUKS volume somewhere":                                    {"workstation", layout("/dev/mapper/vg-root", "/dev/dm-1", "ext4", luks, luksEnc), "skip", ""},
		"LVM on LUKS, as Ubuntu installs it":                                  {"workstation", kind(lv("/dev/dm-1", "lvm"), layout("/dev/mapper/ubuntu--vg-ubuntu--lv", "/dev/dm-1", "ext4", lvmOnLuks, luksEnc)), "pass", ""},
		"LVM on LUKS, from a collector that does not read the kind of volume": {"workstation", layout("/dev/mapper/ubuntu--vg-ubuntu--lv", "/dev/dm-1", "ext4", lvmOnLuks, luksEnc), "skip", ""},
		"root on dm-verity, LVM on LUKS holds other data": {"workstation", kind(lv("/dev/dm-2", "other"), layout("/dev/mapper/root", "/dev/dm-2", "ext4",
			append([]map[string]string{{"name": "/dev/dm-2", "type": "ext4"}}, lvmOnLuks...), luksEnc)), "skip", ""},
		"LVM on LUKS, the kind of volume could not be read": {"workstation", kind(lv("/dev/dm-1", "unreadable"), layout("/dev/mapper/ubuntu--vg-ubuntu--lv", "/dev/dm-1", "ext4", lvmOnLuks, luksEnc)), "skip", ""},
		"LVM on LUKS, the kind is of another volume":        {"workstation", kind(lv("/dev/dm-5", "lvm"), layout("/dev/mapper/ubuntu--vg-ubuntu--lv", "/dev/dm-1", "ext4", lvmOnLuks, luksEnc)), "skip", ""},
		"LVM on LUKS, no kind was written":                  {"workstation", kind(nil, layout("/dev/mapper/ubuntu--vg-ubuntu--lv", "/dev/dm-1", "ext4", lvmOnLuks, luksEnc)), "skip", ""},
		"LVM on LUKS, and a second physical volume that is not encrypted": {"workstation", layout("/dev/mapper/ubuntu--vg-ubuntu--lv", "/dev/dm-1", "ext4",
			append([]map[string]string{{"name": "/dev/sdb1", "parent": "/dev/sdb", "type": "LVM2_member"}}, lvmOnLuks...), luksEnc), "skip", ""},
		"plain partition, LVM on LUKS holds other data": {"workstation", layout("/dev/sda2", "/dev/sda2", "ext4", lvmOnLuks, luksEnc), "fail", "medium"},
		"software RAID, and a LUKS volume":              {"workstation", layout("/dev/md0", "/dev/md0", "ext4", append([]map[string]string{{"name": "/dev/md0", "type": "ext4"}}, luks...), luksEnc), "skip", ""},
		"ZFS":                                           {"workstation", layout("rpool/ROOT/pve-1", "", "zfs", plain, plainEnc), "skip", ""},
		"a network file system":                         {"workstation", layout("192.0.2.5:/export/root", "", "nfs4", plain, plainEnc), "skip", ""},
		"a container":                                   {"workstation", layout("overlay", "", "overlay", nil, nil), "skip", ""},
		"a container by its role":                       {"lxc container for dns", layout("/dev/sda2", "/dev/sda2", "ext4", plain, plainEnc), "skip", ""},
		"no disks reported":                             {"workstation", layout("/dev/sda2", "/dev/sda2", "ext4", nil, plainEnc), "skip", ""},
		"an older collector":                            {"workstation", func(s *snapshot.Snapshot) {}, "skip", ""},
		"the mount list failed": {"workstation", func(s *snapshot.Snapshot) {
			layout("/dev/sda2", "/dev/sda2", "ext4", plain, plainEnc)(s)
			s.Tables["root_mount"] = snapshot.Table{Source: "osquery", Error: "no such table: mounts"}
		}, "skip", ""},
		"no root in the mount list": {"workstation", func(s *snapshot.Snapshot) {
			layout("/dev/sda2", "/dev/sda2", "ext4", plain, plainEnc)(s)
			setRows(s, "root_mount", nil)
		}, "skip", ""},
		"without root rights": {"workstation", func(s *snapshot.Snapshot) {
			layout("/dev/sda2", "/dev/sda2", "ext4", plain, plainEnc)(s)
			s.Warnings = append(s.Warnings, "not-elevated: x")
		}, "skip", ""},
	} {
		var row func(h *charter.Host)
		change := func(*snapshot.Snapshot) {}
		if tc.role != "" {
			row, change = debian(tc.role)
		}
		res := hardRun(t, host, row, func(s *snapshot.Snapshot) { change(s); tc.change(s) })
		ruled(t, res)
		if got := statusOf(res, host, checkSystemDisk); got != tc.want {
			t.Errorf("%s: %s (%s), want %s", name, got, noteOf(res, host, checkSystemDisk), tc.want)
		}
		f, found := byKey(res)["encryption/"+host+"/system-disk"]
		if found != (tc.want == "fail") || found && f.Severity != tc.sev {
			t.Errorf("%s: finding %v, severity %q, want %q", name, found, f.Severity, tc.sev)
		}
	}
}

func TestMacFileVault(t *testing.T) {
	const host = "winbox"
	for name, tc := range map[string]struct {
		rows []map[string]string
		want string
	}{
		"on":      {[]map[string]string{{"name": "/dev/disk3s1", "encrypted": "1", "filevault_status": "on"}, {"name": "/dev/disk3s5", "encrypted": "1", "filevault_status": "on"}}, "pass"},
		"off":     {[]map[string]string{{"name": "/dev/disk3s1", "encrypted": "0", "filevault_status": "off"}}, "fail"},
		"unknown": {[]map[string]string{{"name": "/dev/disk3s1", "encrypted": "0", "filevault_status": "unknown"}, {"name": "/dev/disk3s2", "filevault_status": ""}}, "skip"},
		"mixed":   {[]map[string]string{{"name": "/dev/disk3s1", "filevault_status": "on"}, {"name": "/dev/disk4s1", "filevault_status": "off"}}, "skip"},
		"no rows": {nil, "skip"},
	} {
		res := hardRun(t, host, func(h *charter.Host) { h.OS = "macos" }, func(s *snapshot.Snapshot) {
			s.Platform = "darwin"
			setRows(s, "disk_encryption", tc.rows)
		})
		ruled(t, res)
		if got := statusOf(res, host, checkSystemDisk); got != tc.want {
			t.Errorf("%s: %s (%s), want %s", name, got, noteOf(res, host, checkSystemDisk), tc.want)
		}
		if f, found := byKey(res)["encryption/"+host+"/system-disk"]; found != (tc.want == "fail") || found && f.Severity != "medium" {
			t.Errorf("%s: finding %v %s", name, found, f.Severity)
		}
	}
	res := hardRun(t, host, func(h *charter.Host) { h.OS = "macos" }, func(s *snapshot.Snapshot) { s.Platform = "darwin" })
	if got := statusOf(res, host, checkSystemDisk); got != "skip" {
		t.Errorf("no disk_encryption table: %s", got)
	}
}

const auKey = `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`

func TestWindowsAutoUpdates(t *testing.T) {
	const host = "winbox"
	au := func(pairs ...string) func(s *snapshot.Snapshot) {
		return func(s *snapshot.Snapshot) {
			rows := []map[string]string{}
			for i := 0; i+1 < len(pairs); i += 2 {
				rows = append(rows, map[string]string{"key": auKey, "name": pairs[i], "data": pairs[i+1]})
			}
			setRows(s, "windows_update_policy", rows)
		}
	}
	for name, tc := range map[string]struct {
		change func(s *snapshot.Snapshot)
		want   string
	}{
		"no policy":                       {au(), "pass"},
		"a policy that leaves updates on": {au("NoAutoUpdate", "0", "AUOptions", "4"), "pass"},
		"NoAutoUpdate":                    {au("NoAutoUpdate", "1"), "fail"},
		"AUOptions 1":                     {au("NoAutoUpdate", "0", "AUOptions", "1"), "fail"},
		"a value that is not a number":    {au("NoAutoUpdate", "yes"), "skip"},
		"an older collector":              {func(s *snapshot.Snapshot) {}, "skip"},
		"the policy could not be read": {func(s *snapshot.Snapshot) {
			s.Tables["windows_update_policy"] = snapshot.Table{Source: "osquery", Error: "x"}
		}, "skip"},
		"without administrator rights": {func(s *snapshot.Snapshot) {
			au("NoAutoUpdate", "1")(s)
			s.Warnings = append(s.Warnings, "not-elevated: x")
		}, "skip"},
		"an inventory older than is allowed": {func(s *snapshot.Snapshot) { au()(s); s.CollectedAt = Now.Add(-8 * 24 * time.Hour) }, "skip"},
	} {
		res := hardRun(t, host, nil, tc.change)
		ruled(t, res)
		if got := statusOf(res, host, checkAutoUpdates); got != tc.want {
			t.Errorf("%s: %s (%s), want %s", name, got, noteOf(res, host, checkAutoUpdates), tc.want)
		}
		f, found := byKey(res)["updates/"+host+"/automatic-off"]
		if found != (tc.want == "fail") {
			t.Errorf("%s: finding %v", name, found)
		}
		// It is its own finding, low, without a fix, and does not take the
		// place or the name of the missing-updates finding or of the control
		// "windows-updates".
		if found && (f.Severity != "low" || f.Category != "updates" || len(f.Fixes) != 0 || !strings.Contains(f.Detail, "(windows-updates)") || strings.HasPrefix(f.Key, "windows/")) {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

func TestLinuxAutoUpdates(t *testing.T) {
	const host = "pvebox"
	timer := func(id string) map[string]string {
		return map[string]string{"id": id, "active_state": "active", "sub_state": "waiting", "unit_file_state": "enabled"}
	}
	// A Debian host on which everything is as it should be, the log written
	// daysAgo days before the inventory.
	good := func(daysAgo int) func(s *snapshot.Snapshot) {
		return func(s *snapshot.Snapshot) {
			setRows(s, "deb_packages", append(s.Rows("deb_packages"), map[string]string{"name": "unattended-upgrades", "version": "2.9", "status": "install ok installed"}))
			setRows(s, "update_timers", []map[string]string{timer("apt-daily.timer"), timer("apt-daily-upgrade.timer")})
			setRows(s, "apt_periodic", cfg("apt::periodic::unattended-upgrade=0 10periodic", "apt::periodic::unattended-upgrade=1 20auto-upgrades"))
			setRows(s, "update_log", []map[string]string{{"path": "/var/log/unattended-upgrades/unattended-upgrades.log", "mtime": strconv.FormatInt(s.CollectedAt.Add(-time.Duration(daysAgo)*24*time.Hour).Unix(), 10)}})
		}
	}
	then := func(daysAgo int, more func(s *snapshot.Snapshot)) func(s *snapshot.Snapshot) {
		return func(s *snapshot.Snapshot) { good(daysAgo)(s); more(s) }
	}
	rpm := func(timers ...string) func(s *snapshot.Snapshot) {
		return func(s *snapshot.Snapshot) {
			setRows(s, "deb_packages", nil)
			setRows(s, "rpm_packages", []map[string]string{{"name": "bash", "version": "5.1.8"}})
			rows := []map[string]string{}
			for _, id := range timers {
				rows = append(rows, timer(id))
			}
			setRows(s, "update_timers", rows)
		}
	}
	for name, tc := range map[string]struct {
		role   string // "" leaves the lab's Proxmox hypervisor as it is
		change func(s *snapshot.Snapshot)
		want   string
		says   string
	}{
		"on, and ran yesterday":        {"workstation", good(1), "pass", "20auto-upgrades"},
		"on, and ran 14 days ago":      {"workstation", good(14), "pass", ""},
		"on, but silent for 20 days":   {"workstation", good(20), "fail", "20 days before this inventory"},
		"the package is not installed": {"workstation", func(s *snapshot.Snapshot) { setRows(s, "update_timers", nil) }, "fail", "is not installed"},
		"the timer is not running": {"workstation", then(1, func(s *snapshot.Snapshot) {
			setRows(s, "update_timers", []map[string]string{{"id": "apt-daily-upgrade.timer", "active_state": "inactive"}})
		}), "fail", "apt-daily-upgrade.timer is not running"},
		"apt is told not to": {"workstation", then(1, func(s *snapshot.Snapshot) {
			setRows(s, "apt_periodic", cfg("apt::periodic::unattended-upgrade=1 20auto-upgrades", "apt::periodic::unattended-upgrade=0 99local"))
		}), "fail", "99local sets APT::Periodic::Unattended-Upgrade to 0"},
		"apt is told nothing": {"workstation", then(1, func(s *snapshot.Snapshot) { setRows(s, "apt_periodic", nil) }), "fail", "no file in /etc/apt/apt.conf.d sets"},
		"a value whitehat does not know": {"workstation", then(1, func(s *snapshot.Snapshot) {
			setRows(s, "apt_periodic", cfg("apt::periodic::unattended-upgrade=other 20auto-upgrades"))
		}), "skip", "does not know"},
		"a file that could not be read": {"workstation", then(1, func(s *snapshot.Snapshot) {
			setRows(s, "apt_periodic", cfg("apt::periodic::unattended-upgrade=1 20auto-upgrades", "problem=unreadable 99secret"))
		}), "skip", "could not be read"},
		"an #include, which is not followed": {"workstation", then(1, func(s *snapshot.Snapshot) {
			setRows(s, "apt_periodic", cfg("apt::periodic::unattended-upgrade=1 20auto-upgrades", "directive=include 99more"))
		}), "skip", "does not follow"},
		"apt.conf.d not read by this collector": {"workstation", then(1, func(s *snapshot.Snapshot) { delete(s.Tables, "apt_periodic") }), "skip", "collect again"},
		"the log is not there":                  {"workstation", then(1, func(s *snapshot.Snapshot) { setRows(s, "update_log", nil) }), "skip", "was not found"},
		"the log is dated after the inventory":  {"workstation", good(-3), "skip", "dated after"},
		"an older collector":                    {"workstation", func(s *snapshot.Snapshot) {}, "skip", "collect again"},
		"Proxmox VE":                            {"", good(20), "skip", "Proxmox VE advises against"},
		"a container": {"workstation", then(20, func(s *snapshot.Snapshot) {
			setRows(s, "root_mount", []map[string]string{{"device": "overlay", "path": "/", "type": "overlay"}})
		}), "skip", "container"},
		"without root rights":             {"workstation", then(20, func(s *snapshot.Snapshot) { s.Warnings = append(s.Warnings, "not-elevated: x") }), "skip", "administrator rights"},
		"RPM, the installing timer":       {"workstation", rpm("dnf-automatic-install.timer"), "pass", "dnf-automatic-install.timer"},
		"RPM, the plain timer":            {"workstation", rpm("dnf-automatic.timer"), "pass", "is not read"},
		"RPM, no timer":                   {"workstation", rpm(), "fail", "no dnf-automatic timer"},
		"neither Debian nor RPM packages": {"workstation", func(s *snapshot.Snapshot) { setRows(s, "deb_packages", nil); setRows(s, "update_timers", nil) }, "skip", "neither Debian nor RPM"},
	} {
		var row func(h *charter.Host)
		change := func(*snapshot.Snapshot) {}
		if tc.role != "" {
			row, change = debian(tc.role)
		}
		res := hardRun(t, host, row, func(s *snapshot.Snapshot) { change(s); tc.change(s) })
		ruled(t, res)
		got, note := statusOf(res, host, checkAutoUpdates), noteOf(res, host, checkAutoUpdates)
		if got != tc.want || !strings.Contains(note, tc.says) {
			t.Errorf("%s: %s (%s), want %s saying %q", name, got, note, tc.want, tc.says)
		}
		if f, found := byKey(res)["updates/"+host+"/automatic"]; found != (tc.want == "fail") || found && (f.Severity != "low" || f.Category != "updates") {
			t.Errorf("%s: finding %v %+v", name, found, f)
		}
	}
}

func TestRoleSaysServer(t *testing.T) {
	for role, want := range map[string]bool{
		"file server": true, "Backup Server in the cellar": true, "servers": true, "hypervisor": true, "home-server": true,
		"desktop with GPU": false, "old laptop": false, "laptop, media server": false, "observer": false, "": false, "notebook used as print server": false,
	} {
		if got := roleSaysServer(charter.Host{Role: role}); got != want {
			t.Errorf("role %q: %v, want %v", role, got, want)
		}
	}
	if !roleSaysServer(charter.Host{Role: "node", OS: "proxmox"}) || roleSaysServer(charter.Host{Role: "node", OS: "debian"}) {
		t.Error("the system proxmox is a server system; debian says nothing")
	}
}

// Every hardening finding names a rule: this runs after the tests above (Go
// runs the tests of a file in order) and makes sure they produced a finding
// for every check that is built, so that ruled looked at each of them.
func TestHardeningFindingsNameARule(t *testing.T) {
	if flag.Lookup("test.run").Value.String() != "" || flag.Lookup("test.shuffle").Value.String() != "off" {
		t.Skip("it needs every test before it, in their order")
	}
	for id, rule := range hardRules {
		newHere := map[string]bool{"S2": true, "S3": true, "S4": true, "F4": true, "D1": true, "D2": true, "D3": true, "U2": true, "U3": true}[id]
		if newHere && !rule.Built {
			t.Errorf("%s is built and the table says it is not", id)
		}
		if newHere && !hardSeen[id] {
			t.Errorf("no test produced a finding of %s, so nothing checked that it names its rule", id)
		}
	}
}
