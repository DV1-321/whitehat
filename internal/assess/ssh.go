package assess

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// agentNames are account names that password-guessing programs try on SSH
// servers because AI agents and their tools are often installed under them.
// The name is no fault by itself: it matters where a password is enough to
// sign in.
var agentNames = map[string]bool{
	"claude": true, "openclaw": true, "clawdbot": true, "moltbot": true, "codex": true, "gemini": true, "copilot": true,
	"chatgpt": true, "openai": true, "ollama": true, "agent": true, "aiagent": true, "devin": true, "cursor": true,
}

// sshServes reports whether an SSH server answers on the host.
func sshServes(s *snapshot.Snapshot) bool {
	for _, row := range s.Rows("listening_ports") {
		if p := strings.ToLower(strings.TrimSuffix(row["process"], ".exe")); p == "sshd" {
			return true
		}
	}
	return false
}

// sshAgentAccounts lists accounts a person could sign in to whose name is one
// that guessing programs try.
func sshAgentAccounts(s *snapshot.Snapshot) (out []string) {
	for _, row := range s.Rows("users") {
		name := row["username"]
		if !agentNames[strings.ToLower(name)] {
			continue
		}
		if s.Platform == "windows" {
			if t := strings.ToLower(row["type"]); t != "" && t != "local" && t != "roaming" {
				continue
			}
		} else if sh := row["shell"]; strings.HasSuffix(sh, "nologin") || strings.HasSuffix(sh, "/false") {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// sshAccess judges how an SSH server lets people in. On Windows the collector
// counts, on the host, the server's own log lines about sign-ins of the last
// 30 days by kind and by the address they came from; no account name and no
// line leaves the host. A password that
// was accepted or refused proves that passwords are asked for. The setting
// itself (sshd_config) is not read, so a quiet log proves nothing.
func (r *run) sshAccess(h charter.Host, s *snapshot.Snapshot) {
	if !s.Has("listening_ports") || !sshServes(s) {
		return
	}
	accounts := sshAgentAccounts(s)
	counted := s.Platform == "windows" && s.Has("ssh_signins")
	var accepted, failed, byKey int
	var last string
	// The server's log is small and forgets: what it proves reaches back only
	// to its oldest line, which can be hours on a busy server.
	span := "in the last 30 days at most (how far back the server's log goes was not read)"
	hours := 0.0 // how much time the log covers; 0 when that was not read
	for _, row := range s.Rows("ssh_signins") {
		n, _ := strconv.Atoi(row["n"])
		switch row["kind"] {
		case "log-start":
			if first, err := time.Parse(time.RFC3339Nano, row["first"]); err == nil {
				span, hours = "in the last 30 days", 30*24
				if first.After(s.CollectedAt.Add(-30 * 24 * time.Hour)) {
					span = "since " + day(row["first"]) + ", which is as far back as the server's log goes"
					hours = s.CollectedAt.Sub(first).Hours()
				}
			}
			continue
		case "password-accepted":
			accepted += n
		case "password-failed":
			failed += n
		case "key-accepted":
			byKey += n
			continue
		default:
			continue
		}
		if d := day(row["last"]); d > last {
			last = d
		}
	}
	passwords := counted && accepted+failed > 0
	from := r.sshSources(h, s, span, hours)

	if passwords {
		r.check(h.Name, "SSH sign-in", "fail", fmt.Sprintf("passwords are asked for (%d accepted, %d refused %s)", accepted, failed, span))
		sev := "medium"
		if failed >= failedSignInLimit || len(accounts) > 0 {
			sev = "high"
		}
		detail := fmt.Sprintf("The SSH server on %s recorded %s accepted and %s refused %s, most recently on %s, and %s by key. "+
			"So a password is enough to sign in over SSH. Programs on the internet and on infected devices guess passwords all day, lately also for accounts named after AI agents. "+
			"whitehat reads counts only, never which account.",
			h.Name, plural(accepted, "password sign-in", "password sign-ins"), plural(failed, "password", "passwords"), span, last, plural(byKey, "sign-in", "sign-ins"))
		if failed >= failedSignInLimit {
			detail += fmt.Sprintf(" %d refused passwords is more than mistyping explains.", failed)
		}
		if from.refused != "" {
			detail += " The refused passwords came from: " + from.refused + "."
		}
		if len(accounts) > 0 {
			detail += " " + h.Name + " also has " + plural(len(accounts), "an account", "accounts") + " with a name such programs try: " + strings.Join(accounts, ", ") + "."
		}
		keyFile := false
		for _, row := range s.Rows("ssh_server_files") {
			keyFile = keyFile || strings.HasSuffix(strings.ToLower(row["path"]), "administrators_authorized_keys")
		}
		rec := "First make sure you can sign in to " + h.Name + " with a key, from every device you use, and keep one session open while you change anything. "
		if !keyFile {
			rec = "No key file for administrators exists on " + h.Name + " yet, so set up sign-in by key first (docs.microsoft.com, \"OpenSSH key management\"); otherwise the next step locks you out. Keep one session open while you change anything. "
		}
		rec += "Then, in C:\\ProgramData\\ssh\\sshd_config, set `PasswordAuthentication no` and restart the service (`Restart-Service sshd` in a PowerShell window opened as administrator). Sign in once more from a second window before closing the first."
		ev := []string{r.snapEv(s, "ssh_signins"), r.snapEv(s, "listening_ports"), r.ruleEv("ssh-no-passwords",
			"An SSH server should take keys, not passwords: a password can be guessed, a key cannot",
			"https://man.openbsd.org/sshd_config#PasswordAuthentication")}
		if len(accounts) > 0 {
			ev = append(ev, r.snapEv(s, "users"))
		}
		r.add(Finding{
			Key: "ssh/" + h.Name + "/passwords", Host: h.Name, Category: "access", Severity: bump(sev, h.Criticality, "high"),
			Title:          "A password is enough to sign in to " + h.Name + " over SSH",
			Detail:         detail,
			Recommendation: rec,
			Evidence:       ev,
			Facts:          map[string]string{"password_accepted": strconv.Itoa(accepted), "password_refused": strconv.Itoa(failed), "key_accepted": strconv.Itoa(byKey)},
		})
		return
	}

	switch {
	case counted:
		r.check(h.Name, "SSH sign-in", "pass", fmt.Sprintf("no password was accepted or refused %s (%d sign-ins by key); the setting itself is not read", span, byKey))
	case s.Platform == "windows":
		r.check(h.Name, "SSH sign-in", "skip", "this inventory is from a collector that does not count SSH sign-ins; collect again")
	default:
		note := "whether passwords are accepted is not read on " + s.Platform + " in this version"
		if s.Platform == "linux" {
			note = "sign-ins by password are not counted from the log on linux in this version; the setting is judged by the check \"" + checkSSHPasswords + "\""
		}
		r.check(h.Name, "SSH sign-in", "skip", note)
	}
	if len(accounts) == 0 {
		return
	}
	why := "No password was accepted or refused there " + span + ", but the setting itself is not read."
	if !counted {
		why = "Whether a password is enough to sign in was not checked on this host."
	}
	if s.Platform == "linux" {
		why = "Whether a password is enough to sign in is judged by the check \"" + checkSSHPasswords + "\"."
	}
	r.add(Finding{
		Key: "ssh/" + h.Name + "/agent-accounts", Host: h.Name, Category: "access", Severity: "low",
		Title: fmt.Sprintf("%s runs an SSH server and has %s that password guessers try (%s)", h.Name, plural(len(accounts), "an account name", "account names"), strings.Join(accounts, ", ")),
		Detail: "Programs that guess SSH passwords now try account names that AI agents and their tools are installed under. " +
			"The name is no fault by itself; it matters only where a password is enough to sign in. " + why,
		Recommendation: "Make sure the SSH server on " + h.Name + " takes keys only (`PasswordAuthentication no` in sshd_config), or that this account cannot sign in over SSH (`DenyUsers` or `AllowUsers` in sshd_config). If you do that already, say you expect this.",
		Evidence: []string{r.snapEv(s, "users"), r.snapEv(s, "listening_ports"), r.ruleEv("ssh-no-passwords",
			"An SSH server should take keys, not passwords: a password can be guessed, a key cannot",
			"https://man.openbsd.org/sshd_config#PasswordAuthentication")},
	})
}

// sshFrom is what the addresses of the sign-ins say.
type sshFrom struct {
	refused string // where the refused passwords came from, in words; "" when none or not read
}

// sharedRange is 100.64.0.0/10, the range a private overlay network such as
// Tailscale gives its devices.
var sharedRange = net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// ownRange reports an address of the kind a home network gives its own
// devices: a private range or the overlay range. No address on the internet
// is one.
func ownRange(ip net.IP) bool {
	return !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && (ip.IsPrivate() || sharedRange.Contains(ip))
}

// hostOf names the host of the charter that an address belongs to, from the
// charter's own address column and from the addresses each inventory lists.
//
// The charter is the owner's word; an inventory is what a host says about
// itself, and a host that was taken over says what suits the intruder. So an
// inventory vouches only for an address in a home network's own ranges, never
// for one the charter gives to a host, and not when two inventories claim the
// same address: an address on the internet is then never "one of yours"
// because some inventory lists it.
func (r *run) hostOf(addr string) string {
	if r.addrs == nil {
		r.addrs = map[string]string{}
		fixed := map[string]bool{}
		for _, h := range r.in.Charter.Hosts {
			if h.Address != "" {
				a := addrKey(h.Address)
				r.addrs[a], fixed[a] = h.Name, true
			}
		}
		for name, s := range r.in.Snapshots {
			for _, row := range s.Rows("interface_addresses") {
				a := row["address"]
				if i := strings.IndexByte(a, '%'); i >= 0 {
					a = a[:i]
				}
				ip := net.ParseIP(a)
				if a = addrKey(a); ip == nil || !ownRange(ip) || fixed[a] {
					continue
				}
				who := name
				if was, claimed := r.addrs[a]; claimed && was != name {
					who = "" // two hosts say it is theirs: it is taken for neither's
				}
				r.addrs[a] = who
			}
		}
	}
	return r.addrs[addrKey(addr)]
}

// addrKey writes an address one way, however it was spelled.
func addrKey(a string) string {
	if ip := net.ParseIP(a); ip != nil {
		return ip.String()
	}
	return strings.ToLower(a)
}

// automated is how many sign-ins from one host are more than a person makes
// by hand: a program is doing it, and which one is worth a closer look.
const automated = 100

// sshSources matches the addresses the sign-ins came from to the hosts of the
// charter. A sign-in that was let in from an address no host of the charter
// has is a finding. Many from one host of the charter are a program at work
// there: the round is told to ask that host which.
func (r *run) sshSources(h charter.Host, s *snapshot.Snapshot, span string, hours float64) (out sshFrom) {
	const name = "SSH sign-in sources"
	if s.Platform != "windows" {
		return out
	}
	if !s.Has("ssh_sources") {
		r.check(h.Name, name, "skip", "this inventory is from a collector that does not read where SSH sign-ins came from; collect again")
		return out
	}
	type tally struct {
		who, last  string // a host of the charter, or the address
		lastAt     time.Time
		in, failed int
		known      bool
	}
	by := map[string]*tally{}
	var order []string
	for _, row := range s.Rows("ssh_sources") {
		n, _ := strconv.Atoi(row["n"])
		addr := row["source"]
		ip := net.ParseIP(addr)
		who, known := addr, false
		switch owner := r.hostOf(addr); {
		case ip == nil:
			who = "an address that could not be read"
		case ip.IsLoopback() || owner == h.Name:
			who, known = h.Name+" itself", true
		case owner != "":
			who, known = owner, true
		default:
			who = ip.String()
		}
		t := by[who]
		if t == nil {
			t = &tally{who: who, known: known}
			by[who] = t
			order = append(order, who)
		}
		if row["kind"] == "password-failed" {
			t.failed += n
		} else {
			t.in += n
		}
		if d := day(row["last"]); d > t.last {
			t.last = d
		}
		if at, err := time.Parse(time.RFC3339Nano, row["last"]); err == nil && at.After(t.lastAt) && row["kind"] != "password-failed" {
			t.lastAt = at
		}
	}
	// What the round remembers: how often each host of the charter signs in
	// here. A log that covers less than an hour measures nothing.
	if hours >= 1 {
		r.res.HabitHosts = append(r.res.HabitHosts, h.Name)
		for _, who := range order {
			if t := by[who]; t.known && t.in > 0 && who != h.Name+" itself" {
				r.res.Habits = append(r.res.Habits, Habit{Key: "ssh-in/" + h.Name + "/" + who, Host: h.Name, About: "SSH sign-ins to " + h.Name + " from " + who,
					PerHour: float64(t.in) / hours, Last: t.lastAt, At: s.CollectedAt})
			}
		}
	}
	if len(order) == 0 {
		r.check(h.Name, name, "pass", "no SSH sign-in is in the server's log")
		return out
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := by[order[i]], by[order[j]]
		return a.in+a.failed > b.in+b.failed
	})
	var all, refused, strangers, substance []string
	for _, who := range order {
		t := by[who]
		words := who
		if !t.known {
			words += " (no host of your charter)"
		}
		if t.in > 0 {
			all = append(all, fmt.Sprintf("%s: %d", words, t.in))
		}
		if t.failed > 0 && len(refused) < 5 {
			refused = append(refused, fmt.Sprintf("%s (%d)", words, t.failed))
		}
		if !t.known && t.in > 0 {
			strangers = append(strangers, fmt.Sprintf("%s: %s, the last on %s", who, plural(t.in, "sign-in", "sign-ins"), t.last))
			substance = append(substance, "SSH sign-in to "+h.Name+" from "+who)
		}
	}
	out.refused = strings.Join(refused, ", ")
	if len(all) > 8 {
		all = append(all[:8], fmt.Sprintf("and %d more", len(all)-8))
	}
	note := "sign-ins that were let in " + span + ", by where they came from: " + strings.Join(all, "; ")
	if len(all) == 0 {
		note = "no sign-in was let in " + span
	}
	// A program on another host of the charter that signs in again and again.
	for _, who := range order {
		t := by[who]
		src := r.in.Snapshots[who]
		if !t.known || who == h.Name+" itself" || t.in < automated || src == nil {
			continue
		}
		if at, rows, ok := r.look(who, "scripts"); ok {
			note += fmt.Sprintf(". %d is more than a person signs in by hand; at the closer look of %s, %s", t.in, at.UTC().Format("2006-01-02 15:04 UTC"), running(who, rows))
		} else if r.ask(who, "scripts", fmt.Sprintf("%d SSH sign-ins to %s came from it (%s), more than a person makes by hand", t.in, h.Name, span)) {
			note += fmt.Sprintf(". %d is more than a person signs in by hand: a program on %s does it. Which one is not known yet; the agent's round asks %s for a closer look", t.in, who, who)
		}
	}
	if len(strangers) == 0 {
		r.check(h.Name, name, "pass", note)
		return out
	}
	r.check(h.Name, name, "fail", plural(len(strangers), "address", "addresses")+" outside the charter signed in; "+note)
	if len(strangers) > 20 {
		strangers = append(strangers[:20], fmt.Sprintf("and %d more", len(strangers)-20))
	}
	r.add(Finding{
		Key: "ssh/" + h.Name + "/unknown-source", Host: h.Name, Category: "access", Severity: bump("medium", h.Criticality, "high"),
		Title: fmt.Sprintf("%s signed in to %s over SSH from %s that no host of your charter has", map[bool]string{true: "Something", false: "Devices"}[len(strangers) == 1], h.Name, map[bool]string{true: "an address", false: "addresses"}[len(strangers) == 1]),
		Detail: "The SSH server on " + h.Name + " let these in " + span + ", and neither the charter nor any inventory knows the address:\n- " + strings.Join(strangers, "\n- ") +
			"\nIt may be a device of yours that is not in the charter (a phone, a laptop), or one of your hosts on an address its inventory does not list. If it is neither, someone else has a key or a password for " + h.Name + ". The agent reads the address and the count, not which account.",
		Recommendation: "Find out which device each address is. If it is yours, add it to the Hosts table of the charter with that address, or say you expect this. If you cannot place it, on " + h.Name + " open Event Viewer, Applications and Services Logs, OpenSSH, Operational to see the account, remove keys you do not know from that account's authorized_keys file (for an administrator: C:\\ProgramData\\ssh\\administrators_authorized_keys), and change its password.",
		Evidence:       []string{r.snapEv(s, "ssh_sources"), r.snapEv(s, "listening_ports")},
		Substance:      sortedUniq(substance),
	})
	return out
}

// sshPrograms sign in to other computers.
var sshPrograms = map[string]bool{"ssh": true, "scp": true, "sftp": true, "plink": true, "pscp": true, "rsync": true}

// running says, from the answer to the closer look "scripts", what on a host
// signs in elsewhere or runs a script.
func running(host string, rows []map[string]string) string {
	var out []string
	for _, row := range rows {
		prog := strings.ToLower(strings.TrimSuffix(strings.ToLower(row["name"]), ".exe"))
		by := ""
		if row["parent"] != "" {
			by = ", started by " + row["parent"]
			if row["parent_script"] != "" {
				by += " running " + row["parent_script"]
			}
		}
		switch {
		case sshPrograms[prog]:
			out = append(out, row["name"]+by)
		case row["script"] != "":
			out = append(out, row["name"]+" running "+row["script"]+by)
		}
	}
	if out = uniq(out); len(out) == 0 {
		return "nothing on " + host + " was signing in elsewhere or running a script at that moment; a program that runs for a second at a time is easy to miss"
	}
	sort.Strings(out)
	if len(out) > 6 {
		out = append(out[:6], fmt.Sprintf("and %d more", len(out)-6))
	}
	return "these were running on " + host + ": " + strings.Join(out, "; ")
}
