package assess

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/scan"
	"whitehat/internal/snapshot"
)

// The two checks in this file set what a host says about itself against what
// the newest network scan saw from another machine. A host can be wrong about
// itself, or lie. Both checks only report: they change nothing on any host.
//
// Each ends in pass, fail or "not checked, because ...". A scan that is
// missing, too old or taken from the host itself gives "not checked", never a
// pass.

// probeSSHMethodsRule is the rule sshAccess cites too (ssh.go).
const probeSSHMethodsRule = "ssh-no-passwords"

// freshScan returns the newest network scan when it is young enough to judge
// on, or the reason it is not.
func (r *run) freshScan() (*scan.Scan, string) {
	sc := r.in.Scan
	if sc == nil {
		return nil, "no network scan has been taken"
	}
	maxAge := time.Duration(r.in.Charter.Rules.MaxSnapshotAgeDays) * 24 * time.Hour
	if age := r.in.Now.Sub(sc.StartedAt); age > maxAge {
		return nil, fmt.Sprintf("the newest network scan is %d days old", int(age.Hours()/24))
	}
	return sc, ""
}

// probeScanEv cites the scan file, under the same name the outside view uses.
func (r *run) probeScanEv(sc *scan.Scan) string {
	scanner := feeds.Clean(sc.Scanner)
	return r.evidence(Evidence{
		ID: "scan:" + scanner, Kind: "scan",
		Summary: fmt.Sprintf("nmap %s TCP connect scan from %s, started %s (%s)", feeds.Clean(sc.Nmap.Version), scanner, sc.StartedAt.Format("2006-01-02 15:04 UTC"), scan.Coverage),
		Source:  sc.File, Retrieved: sc.StartedAt.Format(time.RFC3339), SHA256: sc.SHA256,
	})
}

// scanAddress returns an address from a scan file only if it is one; a scan
// file is read from disk and is not trusted to hold nothing else.
func scanAddress(a string) string {
	if ip := net.ParseIP(a); ip != nil {
		return ip.String()
	}
	return "an address that could not be read"
}

// sameMachine reports whether the machine a scan ran on is this host. The scan
// records its own computer name; the charter may write it with another case or
// without the domain.
func sameMachine(scanner, host string) bool {
	short := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		if i := strings.IndexByte(s, '.'); i > 0 {
			s = s[:i]
		}
		return s
	}
	return short(scanner) != "" && short(scanner) == short(host)
}

// SSHOffer is what the SSH servers of one host answered when the newest fresh
// scan asked them which sign-in methods they offer (whitehat scan -ssh).
//
// Asked is true only when at least one address gave an answer that was
// understood; then Methods, Password and Keyboard hold for the host (the union
// over its addresses). Otherwise Why says, in whitehat's own words, why
// nothing is known. Another check that has read the host's sshd_config can
// compare its result with this: "the files say no passwords" together with
// Asked && Password is a contradiction.
type SSHOffer struct {
	Asked    bool
	Methods  []string // sorted, from OpenSSH's own method names only
	Password bool     // "password" is offered
	Keyboard bool     // "keyboard-interactive" is offered
	Lines    []string // one line per address that answered
	Other    []string // addresses that were asked and gave no usable answer, with the reason
	Why      string   // why nothing is known; empty when Asked
	Applies  bool     // the scan saw port 22 answer on the host, or asked it
	Evidence string   // the scan's evidence id; empty when no scan is fresh
}

// sshOffers reads the SSH answers for one host out of the newest scan.
func (r *run) sshOffers(host string) (o SSHOffer) {
	sc, why := r.freshScan()
	if sc == nil {
		o.Why = why + "; run: whitehat scan -ssh"
		return o
	}
	o.Evidence = r.probeScanEv(sc)
	scanner := feeds.Clean(sc.Scanner)
	targets, port22 := 0, 0
	seen := map[string]bool{}
	for _, t := range sc.Targets {
		if t.Host != host {
			continue
		}
		targets++
		for _, p := range t.Open {
			if p == 22 {
				port22++
			}
		}
		a := t.SSH
		if a == nil {
			continue
		}
		o.Applies = true
		addr := scanAddress(t.Address)
		switch a.State {
		case scan.SSHOffered:
			var ms []string
			for _, m := range a.Methods {
				if scan.KnownSSHMethod(m) {
					ms = append(ms, m)
					seen[m] = true
				}
			}
			if len(ms) == 0 {
				o.Other = append(o.Other, addr+": the answer was not understood")
				continue
			}
			sort.Strings(ms)
			o.Asked = true
			o.Lines = append(o.Lines, fmt.Sprintf("%s (%s): %s", addr, scopeLabel[t.Scope], strings.Join(ms, ", ")))
		case scan.SSHUnreached:
			o.Other = append(o.Other, addr+": the ssh program could not connect")
		default:
			o.Other = append(o.Other, addr+": the answer was not understood (what a server says besides its list of methods is never kept)")
		}
	}
	o.Applies = o.Applies || port22 > 0
	for m := range seen {
		o.Methods = append(o.Methods, m)
	}
	sort.Strings(o.Methods)
	o.Password, o.Keyboard = seen["password"], seen["keyboard-interactive"]
	switch {
	case o.Asked:
	case sc.SSHProbe == nil:
		o.Why = "the newest network scan did not ask the SSH servers; run: whitehat scan -ssh"
	case sc.SSHProbe.NotRun == scan.SSHUnsafeClient:
		o.Why = "the question was not asked: on " + scanner + " someone who is not an administrator could replace the ssh program, so whitehat did not run it"
	case sc.SSHProbe.NotRun == scan.SSHNoTempFolder:
		o.Why = "the question was not asked: no private temporary folder could be made on " + scanner
	case sc.SSHProbe.NotRun != "":
		o.Why = "the question was not asked: the OpenSSH client (ssh) is not installed in its standard folder on " + scanner
	case len(o.Other) > 0:
		o.Why = strings.Join(o.Other, "; ")
	case targets == 0:
		o.Why = "it was not scanned from " + scanner
	default:
		o.Why = "port 22 did not answer from " + scanner + ", so there was no SSH server to ask (one on another port is not asked)"
	}
	return o
}

// sshProbe judges what a host's SSH server itself says it offers (S5). The
// answer comes from the server, not from its files, so it holds whatever
// Include and Match lines the files have, on any system, and for a host
// without a collector.
//
// What it does not prove: the answer is for an account that does not exist,
// asked from the machine that scanned. Other accounts or other addresses can
// get a different answer, and whether root may sign in is not shown.
//
// keyboard-interactive is reported, at a lower severity than password. On
// most hosts it is PAM asking for the account's password, which can be
// guessed like any other; but it can also be a one-time code, and the answer
// does not show which. So it is not called a password, and it is not passed.
//
// It runs after sshAccess: when that already reported, from the host's log,
// that a password is enough, this adds no second finding about the same thing.
func (r *run) sshProbe(h charter.Host, s *snapshot.Snapshot) {
	const name = "SSH methods offered"
	o := r.sshOffers(h.Name)
	if !o.Applies && !sshServes(s) {
		return // no SSH server is known on this host: nothing to judge
	}
	if !o.Asked {
		r.check(h.Name, name, "skip", o.Why)
		return
	}
	sc := r.in.Scan
	scanner := feeds.Clean(sc.Scanner)
	when := sc.StartedAt.Format("2006-01-02 15:04 UTC")
	r.cover(fmt.Sprintf("What the SSH servers offer was asked from one place (%s): %s.", scanner, scan.SSHCoverage))
	said := fmt.Sprintf("asked from %s on %s, the SSH server offers: %s", scanner, when, strings.Join(o.Lines, "; "))
	if len(o.Other) > 0 {
		said += "; no answer from " + strings.Join(o.Other, "; ")
	}
	if !o.Password && !o.Keyboard {
		r.check(h.Name, name, "pass", said+". No password is offered to an unknown account; other accounts and whether root may sign in are not shown by this")
		return
	}
	ev := []string{o.Evidence, r.ruleEv(probeSSHMethodsRule,
		"An SSH server should take keys, not passwords: a password can be guessed, a key cannot",
		"https://man.openbsd.org/sshd_config#PasswordAuthentication")}
	ev = append(ev, r.hardRuleEv("S5"))
	if s.Has("listening_ports") {
		ev = append(ev, r.snapEv(s, "listening_ports"))
	}
	file := "/etc/ssh/sshd_config and the files in /etc/ssh/sshd_config.d (the first value sshd reads wins, and those files are read first)"
	restart := "restart the SSH service (`sudo systemctl restart ssh`, or `sshd` on some systems)"
	if s.Platform == "windows" {
		file, restart = `C:\ProgramData\ssh\sshd_config`, "restart the service (`Restart-Service sshd` in a PowerShell window opened as administrator)"
	}
	rec := "First make sure you can sign in to " + h.Name + " with a key, from every device you use, and keep one session open while you change anything. Then, in " + file +
		", set `PasswordAuthentication no` and `KbdInteractiveAuthentication no`, and " + restart + ". Sign in once more from a second window before closing the first, then run `whitehat scan -ssh` again to see what the server offers now."
	limits := " This is the server's own answer for an account that does not exist (" + scan.ProbeUser + "), asked from " + scanner +
		" without sending a password or a key. A Match block in sshd_config can give other accounts or other addresses a different answer, and whether root may sign in is not shown."
	facts := map[string]string{"methods": strings.Join(o.Methods, ","), "scanner": scanner}

	// What the host's own files say (the check on sshd_config, S2), when that
	// check gave an answer. The same thing is not reported twice: where the
	// files or the host's sign-in log already say a password is enough, the
	// server's answer confirms it in the check and adds no second finding.
	filesSay := ""
	for _, c := range r.res.Checks {
		if c.Host == h.Name && c.Name == checkSSHPasswords && (c.Status == "pass" || c.Status == "fail") {
			filesSay = c.Status
		}
	}
	for _, f := range r.res.Findings {
		switch f.Key {
		case "ssh/" + h.Name + "/passwords":
			r.check(h.Name, name, "fail", said+"; this confirms the finding from the host's own sign-in log, and no second finding is made")
			return
		case "ssh/" + h.Name + "/password-setting":
			r.check(h.Name, name, "fail", said+"; this confirms what the host's sshd_config says (the check \""+checkSSHPasswords+"\"), and no second finding is made")
			return
		}
	}
	const usual = " Both cannot be right. The usual reasons: the SSH service was not restarted after the file was changed, a Match block gives some accounts or addresses another answer, or the server reads a file whitehat did not."

	if !o.Password {
		// sshd offers keyboard-interactive with UsePAM no as well, when no
		// password can get through it; the answer does not show which. So it
		// counts only where the files say UsePAM yes, or say nothing.
		pam := ""
		if filesSay == "pass" {
			pam = sshdSetting(s, "usepam").Value
		}
		if pam == "no" {
			r.check(h.Name, name, "pass", said+". keyboard-interactive is offered, but the host's sshd_config says UsePAM no, and then no password gets through it; `password` is not offered. Other accounts and whether root may sign in are not shown by this")
			return
		}
		f := Finding{
			Key: "ssh/" + h.Name + "/offers-keyboard-interactive", Host: h.Name, Category: "access", Severity: "low",
			Title: "The SSH server on " + h.Name + " offers keyboard-interactive sign-in, which usually means a password",
			Detail: "A" + said[1:] + ". It does not offer `password`, but it offers `keyboard-interactive`. On most systems that is the server asking for the account's password in another way (through PAM), and such a password can be guessed like any other. " +
				"It can also be a one-time code from an authenticator; the answer does not show which." + limits,
			Recommendation: "If you set up a one-time code for SSH on " + h.Name + ", say you expect this. Otherwise: " + rec,
			Evidence:       ev,
			Facts:          facts,
			Substance:      []string{"SSH server on " + h.Name + " offers keyboard-interactive"},
		}
		note := said + ". keyboard-interactive usually asks for the account's password, but can also be a one-time code; the answer does not show which"
		if pam == "yes" {
			f.Severity = "medium"
			f.Title = "The SSH server on " + h.Name + " offers keyboard-interactive sign-in, though its files say it does not"
			f.Detail = "A" + said[1:] + ". It offers `keyboard-interactive`. The files on " + h.Name + " say UsePAM yes, so that is PAM asking for the account's password; and they were read as not letting a password alone sign in (the check \"" + checkSSHPasswords + "\")." + usual + limits
			f.Recommendation = rec
			f.Facts["contradicts_files"] = "yes"
			note = said + ". keyboard-interactive is offered; this contradicts sshd_config, which was read as not letting a password in that way"
		}
		r.check(h.Name, name, "fail", note)
		r.add(f)
		return
	}
	note := said + ". A password is offered"
	files := ""
	title := "The SSH server on " + h.Name + " offers sign-in by password"
	if filesSay == "pass" {
		files = " The files on " + h.Name + " say otherwise: its sshd_config was read as not letting a password alone sign in (the check \"" + checkSSHPasswords + "\")." + usual
		title = "The SSH server on " + h.Name + " offers sign-in by password, though its files say it does not"
		note += "; this contradicts sshd_config, which says no"
		facts["contradicts_files"] = "yes"
	}
	r.check(h.Name, name, "fail", note)
	also := ""
	if o.Keyboard {
		also = " It also offers `keyboard-interactive`, which on most systems asks for the same password in another way; turning off `password` alone would leave that open."
	}
	r.add(Finding{
		Key: "ssh/" + h.Name + "/offers-password", Host: h.Name, Category: "access", Severity: "medium",
		Title: title,
		Detail: "A" + said[1:] + ". So a password is enough to try to sign in over SSH, whatever the server's files appear to say. " +
			"Programs on the internet and on infected devices guess passwords all day." + files + also + limits,
		Recommendation: rec,
		Evidence:       ev,
		Facts:          facts,
		Substance:      []string{"SSH server on " + h.Name + " offers password sign-in"},
	})
}

// hostSaysBlocked reads whether the host itself reports that its firewall
// blocks incoming connections unless a rule allows them. The answer is
// "blocked", "open" (the host does not claim it) or "unknown", with the reason
// for the last two.
//
// Windows: the verdict of the firewall check (windowsFirewall) is used as it
// stands; it passes only when every network type is on and blocks by default.
// Linux: the policy of the INPUT chain in iptables, which is also what ufw
// sets. A rule at the end of the chain that drops everything is not counted
// as a default here, so such a host is not judged.
func (r *run) hostSaysBlocked(h charter.Host, s *snapshot.Snapshot) (state, why string, ev []string) {
	switch s.Platform {
	case "windows":
		if !s.Has("firewall_profiles") {
			return "unknown", "the inventory of " + h.Name + " has no firewall settings", nil
		}
		for _, c := range r.res.Checks {
			if c.Host != h.Name || c.Name != "firewall" {
				continue
			}
			switch c.Status {
			case "pass":
				return "blocked", "", []string{r.snapEv(s, "firewall_profiles")}
			case "fail":
				return "open", h.Name + " itself reports that its firewall does not block incoming connections on every network type (see the firewall check)", nil
			}
		}
		return "unknown", "the Windows Firewall settings of " + h.Name + " could not be read", nil
	case "linux":
		if !s.Has("iptables") {
			return "unknown", "the inventory of " + h.Name + " has no iptables table", nil
		}
		policy := ""
		for _, row := range s.Rows("iptables") {
			if row["chain"] == "INPUT" && row["policy"] != "" {
				policy = row["policy"]
			}
		}
		switch policy {
		case "DROP", "REJECT":
			return "blocked", "", []string{r.snapEv(s, "iptables")}
		case "ACCEPT":
			return "open", "the INPUT policy on " + h.Name + " is ACCEPT, so the host does not report that it blocks incoming connections by default", nil
		}
		return "unknown", "the INPUT policy of " + h.Name + " is not in its inventory (the rules of a host that uses nftables cannot be read)", nil
	case "":
		return "unknown", h.Name + " has no inventory, so what its firewall reports is not known", nil
	}
	return "unknown", "whether the firewall blocks by default is not read on " + s.Platform + " in this version", nil
}

// firewallOutside sets the firewall a host reports against what the network
// saw (F6). When the host says incoming connections are blocked by default,
// and the newest scan still connected, over the local network, to a port the
// charter does not list, both cannot be the whole story: a rule lets the port
// through, or the firewall is not doing what the host reports.
//
// How it differs from the outside view (outside.go): that check reports every
// unlisted port that answers, whatever the firewall says, and rates each port
// by what it is. This one fires only where the host's own firewall check
// passed, so that a "pass" there is not read as "nothing gets in". It names
// the ports and leaves what they are, and how bad, to the outside view's
// finding. The network exposure check (common.go) is about ports the host
// says it listens on; it does not know whether they can be reached.
//
// What a scan result stands for: the view from one machine (the scanner) to
// one address. Three cases are left out. A scan from the host itself: Plan
// never scans the scanner's own addresses, and a result under the host's own
// name is not judged here either. Tailnet addresses: Tailscale puts its own
// allow rules in front of the firewall's default, so a port that answers
// there says nothing about the default. And an address the scan did not
// reach.
//
// It runs after the firewall check and the outside view.
func (r *run) firewallOutside(h charter.Host, s *snapshot.Snapshot) {
	const name = "firewall seen from outside"
	sc, why := r.freshScan()
	if sc == nil {
		r.check(h.Name, name, "skip", why+"; run: whitehat scan")
		return
	}
	scanner := feeds.Clean(sc.Scanner)
	// The charter may call the host something other than its computer name,
	// so the name its own inventory gives is asked too.
	if sameMachine(sc.Scanner, h.Name) || sameMachine(sc.Scanner, s.First("system_info")["hostname"]) {
		r.check(h.Name, name, "skip", "the newest network scan was taken from "+h.Name+" itself, and a machine cannot give an outside view of itself")
		return
	}
	state, why, ev := r.hostSaysBlocked(h, s)
	if state != "blocked" {
		r.check(h.Name, name, "skip", why)
		return
	}
	scanned, tailnet, open := 0, 0, 0
	var ports, lines, substance []string
	facts := map[string]string{"scanner": scanner}
	for _, t := range sc.Targets {
		if t.Host != h.Name || t.Error != "" {
			continue
		}
		if t.Scope != "lan" {
			tailnet++
			continue
		}
		scanned++
		addr := scanAddress(t.Address)
		for _, p := range t.Open {
			if p < 1 || p > 65535 {
				continue
			}
			open++
			if exp, ok := r.in.Charter.Expected(h.Name, p, "tcp"); ok && bindAllows(exp.Bind, t.Scope) {
				continue
			}
			ports = append(ports, strconv.Itoa(p))
			lines = append(lines, fmt.Sprintf("%d/tcp on %s", p, addr))
			substance = append(substance, fmt.Sprintf("port %d/tcp on %s answers through its firewall", p, h.Name))
			facts["port_"+strconv.Itoa(p)] = addr
		}
	}
	if scanned == 0 {
		note := "no address of " + h.Name + " on the local network was scanned from " + scanner
		if tailnet > 0 {
			note += "; its tailnet address was, but Tailscale's own rules sit in front of the firewall's default, so that says nothing about it"
		}
		r.check(h.Name, name, "skip", note)
		return
	}
	when := sc.StartedAt.Format("2006-01-02 15:04 UTC")
	if len(lines) == 0 {
		r.check(h.Name, name, "pass", fmt.Sprintf("%s reports that it blocks incoming connections by default, and from %s on %s only ports the charter lists answered (%d)", h.Name, scanner, when, open))
		return
	}
	r.check(h.Name, name, "fail", fmt.Sprintf("%s reports that it blocks incoming connections by default, yet %s the charter does not list answered from %s", h.Name, plural(len(lines), "port", "ports"), scanner))
	ev = append(ev, r.probeScanEv(sc), "charter:expected-listeners", r.hardRuleEv("F6"))
	rec := "On " + h.Name + ", list the firewall rules that let these ports in: `sudo ufw status verbose`, or `sudo iptables -S INPUT`. "
	if s.Platform == "windows" {
		rec = "On " + h.Name + ", in PowerShell as administrator, list the rules that let these ports in: `Get-NetFirewallPortFilter | Where-Object { $_.LocalPort -in " + strings.Join(sortedUniq(ports), ",") + " } | Get-NetFirewallRule | Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' }` (a rule for all ports or for a range does not show in that list). "
	}
	rec += "For each port: if other machines need it, add it to Expected listeners in the charter. If not, remove or narrow the rule, then run `whitehat scan` again to confirm the port no longer answers. whitehat changes no firewall rule itself."
	more := ""
	for _, f := range r.res.Findings {
		if f.Key == "outside/"+h.Name {
			more = " What each port is, and how serious, is in the finding about the outside view of " + h.Name + "; this finding is about the firewall's answer only."
		}
	}
	r.add(Finding{
		Key: "firewall-outside/" + h.Name, Host: h.Name, Category: "firewall", Severity: "medium",
		Title: fmt.Sprintf("The firewall on %s reports that it blocks incoming connections, yet %s got through from %s", h.Name, plural(len(lines), "unlisted port", "unlisted ports"), scanner),
		Detail: h.Name + " itself reports that its firewall is on and blocks incoming connections unless a rule allows them. A network scan from " + scanner + " on " + when +
			" still connected to these ports over the local network, and the charter does not list them:\n- " + strings.Join(lines, "\n- ") +
			"\nSo either a firewall rule on " + h.Name + " lets them in (the usual reason: a program added the rule when it was installed), or the firewall is not doing what the host reports. " +
			"whitehat does not read single firewall rules, so it cannot say which. A firewall check that passed does not mean nothing gets in." + more,
		Recommendation: rec,
		Evidence:       ev,
		Facts:          facts,
		Substance:      sortedUniq(substance),
	})
}
