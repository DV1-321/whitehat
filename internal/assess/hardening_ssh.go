package assess

import (
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// The names of the three checks on sshd_config.
const (
	checkSSHPasswords = "SSH passwords (sshd_config)"
	checkSSHRoot      = "SSH root sign-in (sshd_config)"
	checkSSHUnsafe    = "SSH empty passwords and user environment (sshd_config)"
)

// sshdDefaults are what OpenSSH does when no file sets a keyword, and
// sshdKnown the values whitehat knows for each.
var sshdDefaults = map[string]string{"passwordauthentication": "yes", "permitrootlogin": "prohibit-password", "permitemptypasswords": "no", "permituserenvironment": "no",
	sshdKbd: "yes", "usepam": "no", sshdMethods: "any"}

var sshdKnown = map[string]map[string]bool{
	"passwordauthentication": {"yes": true, "no": true},
	"permitemptypasswords":   {"yes": true, "no": true},
	"permituserenvironment":  {"yes": true, "no": true},
	"permitrootlogin":        {"yes": true, "no": true, "prohibit-password": true, "without-password": true, "forced-commands-only": true},
	sshdKbd:                  {"yes": true, "no": true},
	"usepam":                 {"yes": true, "no": true},
}

// The collector writes ChallengeResponseAuthentication, the old name of the
// same setting, as KbdInteractiveAuthentication.
const (
	sshdKbd     = "kbdinteractiveauthentication"
	sshdMethods = "authenticationmethods"
)

// sshdLater are the keywords the collector keeps since it reads how a
// password can get in besides PasswordAuthentication. An inventory from before
// has no rows for them, which must not be read as "no file sets them".
var sshdLater = map[string]bool{sshdKbd: true, "usepam": true, sshdMethods: true}

// sshdAlone are the sign-in methods that, by themselves, are more than a
// password; sshdByPassword those a password can satisfy.
var (
	sshdAlone      = map[string]bool{"publickey": true, "hostbased": true, "gssapi-with-mic": true}
	sshdByPassword = map[string]bool{"password": true, "keyboard-interactive": true}
)

// sshdKnows says whether whitehat knows a value of a keyword. A value of
// AuthenticationMethods is "any" or lists of methods it knows (the collector
// writes any other name as "other").
func sshdKnows(keyword, value string) bool {
	if keyword != sshdMethods {
		return sshdKnown[keyword][value]
	}
	if value == "any" {
		return true
	}
	lists := strings.Fields(value)
	for _, list := range lists {
		for _, m := range strings.Split(list, ",") {
			if !sshdAlone[m] && !sshdByPassword[m] {
				return false
			}
		}
	}
	return len(lists) > 0
}

// sshdAnswer is what the files say sshd uses for one keyword.
type sshdAnswer struct {
	// Value holds for every sign-in that no Match block speaks about: "yes",
	// "no" and so on. Empty when it is not known; Why then says why.
	Value string
	Why   string
	// File is the file whose line decides; empty when no file sets the
	// keyword and Value is OpenSSH's own default.
	File string
	// Some are the values that Match blocks give to some sign-ins only, each
	// as "value in file". They never change Value.
	Some []string
}

// where says in words where the value comes from.
func (a sshdAnswer) where(keyword string) string {
	if a.File == "" {
		return "no file sets " + keyword + ", and OpenSSH then uses " + a.Value
	}
	return a.File + " says " + keyword + " " + a.Value
}

// sshdSetting works out one keyword of sshd_config from the rows the
// collector wrote (collect, configfiles.go), which stand in the order sshd
// reads the lines: the drop-in files where the Include line is, in name order.
//
//   - sshd uses the first value it meets, so the first row decides;
//   - a value inside "Match all" holds for every sign-in and replaces it;
//   - a value inside any other Match block holds for some sign-ins only. It is
//     listed in Some and never taken as the value;
//   - when the main file includes anything but its own drop-in folder, when a
//     file could not be read, or when the deciding value is not one whitehat
//     knows, the answer is "not known", with the reason.
//
// What it does not prove: this is what the files say. A server started with
// other options, or not reloaded since a file changed, can do something else.
func sshdSetting(s *snapshot.Snapshot, keyword string) sshdAnswer {
	t, ok := s.Tables["sshd_config"]
	switch {
	case !ok:
		return sshdAnswer{Why: "this inventory is from a collector that does not read sshd_config; collect again"}
	case t.Error != "":
		return sshdAnswer{Why: "sshd_config could not be read"}
	case sshdLater[keyword] && !strings.Contains(t.Query, "UsePAM"):
		return sshdAnswer{Why: "this inventory is from a collector that does not read whether a password gets in through keyboard-interactive sign-in (KbdInteractiveAuthentication, UsePAM, AuthenticationMethods); collect again"}
	}
	rows := bySeq(t.Rows)
	if why := configProblem(rows); why != "" {
		return sshdAnswer{Why: why}
	}
	var a sshdAnswer
	global, all := "", ""
	var globalFile, allFile string
	for _, row := range rows {
		switch {
		case row["keyword"] == "include" && row["value"] != "dropins":
			return sshdAnswer{Why: row["file"] + " includes a file outside /etc/ssh/sshd_config.d, which whitehat does not read"}
		case row["keyword"] != keyword:
		case row["match"] == "":
			if global == "" {
				global, globalFile = row["value"], row["file"]
			}
		case row["match"] == "all":
			if all == "" {
				all, allFile = row["value"], row["file"]
			}
		default:
			a.Some = append(a.Some, row["value"]+" in "+row["file"])
		}
	}
	a.Value, a.File = global, globalFile
	if all != "" {
		a.Value, a.File = all, allFile
	}
	if a.Value == "" {
		a.Value = sshdDefaults[keyword]
	}
	if !sshdKnows(keyword, a.Value) {
		return sshdAnswer{Why: a.File + " gives " + keyword + " a value whitehat does not know"}
	}
	a.Some = uniq(a.Some)
	return a
}

// passwordAlone says whether a password, and nothing else, signs in under one
// set of values, and through which methods ("password",
// "keyboard-interactive").
//
// A method takes a password when it is password and PasswordAuthentication is
// yes, or keyboard-interactive and both KbdInteractiveAuthentication and
// UsePAM are yes: sshd then hands the question to PAM, which asks for the
// account's password. (With UsePAM no sshd on Linux still offers
// keyboard-interactive, but nothing stands behind it.) With
// AuthenticationMethods any, one such method is enough. Otherwise one of its
// lists must be made only of such methods: "publickey,password" needs a key as
// well, "publickey password" does not.
func passwordAlone(pa, kbd, pam, methods string) (ways []string) {
	on := map[string]bool{"password": pa == "yes", "keyboard-interactive": kbd == "yes" && pam == "yes"}
	seen := map[string]bool{}
	if methods == "any" {
		seen = on
	}
	for _, list := range strings.Fields(methods) {
		if list == "any" {
			continue
		}
		all := true
		ms := strings.Split(list, ",")
		for _, m := range ms {
			all = all && on[m]
		}
		for _, m := range ms {
			seen[m] = seen[m] || all
		}
	}
	for _, m := range []string{"password", "keyboard-interactive"} {
		if seen[m] {
			ways = append(ways, m)
		}
	}
	return ways
}

// sshdPasswordAnswer is what the files of an SSH server say about signing in
// with a password alone.
type sshdPasswordAnswer struct {
	// Alone is "yes", "no", or "" when the files do not settle it; Why then
	// says why.
	Alone string
	Why   string
	// Ways are the methods a password gets in through, when Alone is yes.
	Ways []string
	// Said tells in words which settings decide, each with its file.
	Said string
	// PAM is the value of UsePAM, "" when not known.
	PAM string
	// Match are the lines in Match blocks that let a password alone in for
	// some sign-ins, when Alone is no.
	Match []string
}

// someValues are the values Match blocks give a keyword, without their files.
func someValues(a sshdAnswer, keyword string) (out []string) {
	for _, s := range a.Some {
		if i := strings.LastIndex(s, " in "); i > 0 && sshdKnows(keyword, s[:i]) {
			out = append(out, s[:i])
		}
	}
	return out
}

// sshdPasswordAlone works out S2 from the four settings that decide it. A
// setting that is not known is tried both ways: when the answer is the same
// either way it stands, and when it is not, the answer is "not known" with
// that setting's reason.
func sshdPasswordAlone(s *snapshot.Snapshot) sshdPasswordAnswer {
	pa, kbd := sshdSetting(s, "passwordauthentication"), sshdSetting(s, sshdKbd)
	pam, am := sshdSetting(s, "usepam"), sshdSetting(s, sshdMethods)
	out := sshdPasswordAnswer{PAM: pam.Value}
	either := func(a sshdAnswer, both ...string) []string {
		if a.Value != "" {
			return []string{a.Value}
		}
		if out.Why == "" {
			out.Why = a.Why
		}
		return both
	}
	pas, kbds, pams := either(pa, "yes", "no"), either(kbd, "yes", "no"), either(pam, "yes", "no")
	ams := either(am, "any", "publickey")
	yes, no := 0, 0
	for _, a := range pas {
		for _, k := range kbds {
			for _, p := range pams {
				for _, m := range ams {
					if ways := passwordAlone(a, k, p, m); len(ways) > 0 {
						yes++
						out.Ways = ways
					} else {
						no++
					}
				}
			}
		}
	}
	if yes > 0 && no > 0 {
		out.Ways = nil
		return out
	}
	out.Why = ""
	// Which settings decide, in words.
	var said []string
	say := func(a sshdAnswer, name string) {
		if a.Value != "" {
			said = append(said, a.where(name))
		}
	}
	if yes > 0 {
		out.Alone = "yes"
		for _, w := range out.Ways {
			if w == "password" {
				say(pa, "PasswordAuthentication")
			} else {
				say(kbd, "KbdInteractiveAuthentication")
				say(pam, "UsePAM")
			}
		}
		if am.Value != "any" {
			say(am, "AuthenticationMethods")
		}
		out.Said = strings.Join(said, "; ")
		return out
	}
	out.Alone = "no"
	say(pa, "PasswordAuthentication")
	say(kbd, "KbdInteractiveAuthentication")
	if kbd.Value != "no" {
		say(pam, "UsePAM")
	}
	if am.Value != "" && am.Value != "any" {
		say(am, "AuthenticationMethods")
	}
	out.Said = strings.Join(said, "; ")
	// A Match block that gives one of the settings a value under which a
	// password alone gets in. UsePAM cannot stand in a Match block.
	if out.PAM != "" && pa.Value != "" && kbd.Value != "" && am.Value != "" {
		out.Match = sshdMatchOpens(pa, kbd, am, out.PAM)
	}
	return out
}

// sshdMatchOpens lists the lines in Match blocks that let a password alone in
// for some sign-ins, where the settings for everybody do not. Which lines
// stand in the same block is not collected, so every mix of the values the
// blocks give is tried, and a line is listed when its value is part of a mix
// that lets a password in. UsePAM cannot stand in a Match block.
func sshdMatchOpens(pa, kbd, am sshdAnswer, pam string) (lines []string) {
	settings := []struct {
		name, keyword string
		a             sshdAnswer
	}{{"PasswordAuthentication", "passwordauthentication", pa}, {"KbdInteractiveAuthentication", sshdKbd, kbd}, {"AuthenticationMethods", sshdMethods, am}}
	var values [3][]string
	for i, st := range settings {
		values[i] = append([]string{st.a.Value}, someValues(st.a, st.keyword)...)
	}
	opening := [3]map[string]bool{{}, {}, {}}
	for _, a := range values[0] {
		for _, k := range values[1] {
			for _, m := range values[2] {
				if len(passwordAlone(a, k, pam, m)) > 0 {
					opening[0][a], opening[1][k], opening[2][m] = true, true, true
				}
			}
		}
	}
	for i, st := range settings {
		for _, line := range st.a.Some {
			if cut := strings.LastIndex(line, " in "); cut > 0 && line[:cut] != st.a.Value && opening[i][line[:cut]] {
				lines = append(lines, st.name+" "+line)
			}
		}
	}
	return uniq(lines)
}

// sshdPasswords says whether the files of an SSH server let a password be
// enough to sign in: "yes", "no", or "" with the reason it is not known. It
// is the answer of the check checkSSHPasswords without that check's
// conditions (a fresh inventory taken with administrator rights, an SSH
// server that listens); a caller that compares it with something else should
// read that check's status too.
func sshdPasswords(s *snapshot.Snapshot) (answer, why string) {
	a := sshdPasswordAlone(s)
	return a.Alone, a.Why
}

// someWith keeps the Match-block values that begin with one of the given
// values.
func someWith(some []string, values ...string) (out []string) {
	for _, s := range some {
		for _, v := range values {
			if strings.HasPrefix(s, v+" in ") {
				out = append(out, s)
			}
		}
	}
	return out
}

const sshdLimit = " This is what the files say; whitehat did not ask the server itself. A server that was not reloaded since a file changed, or was started with other options, can differ: `sudo sshd -T` prints what it would use."

const sshdReload = "Then check the files with `sudo sshd -t` and reload the server (`sudo systemctl reload ssh` on Debian and Ubuntu, `sudo systemctl reload sshd` elsewhere). Keep one session open and sign in once more from a second window before closing it."

// sshdSettings judges three settings of the SSH server of a Linux host from
// its configuration files: whether a password is enough to sign in, whether
// root may sign in, and whether empty passwords or a user's own environment
// are allowed. It runs only where an SSH server listens.
func (r *run) sshdSettings(h charter.Host, s *snapshot.Snapshot) {
	names := []string{checkSSHPasswords, checkSSHRoot, checkSSHUnsafe}
	elevated := true
	for _, w := range s.Warnings {
		elevated = elevated && !strings.HasPrefix(w, "not-elevated")
	}
	// Without root rights osquery names no program behind a port, so whether
	// an SSH server runs is itself not known.
	if elevated && s.Has("listening_ports") && !sshServes(s) {
		return
	}
	if !r.hardReady(h, s, names...) {
		return
	}
	if !s.Has("listening_ports") {
		for _, n := range names {
			r.check(h.Name, n, "skip", "not checked: the listening ports were not collected, so whether an SSH server runs is not known")
		}
		return
	}
	ev := []string{r.snapEv(s, "sshd_config"), r.snapEv(s, "listening_ports")}
	proxmox := r.isProxmox(h)

	// S2: a password is not enough.
	// PasswordAuthentication no does not settle it: with UsePAM yes, which the
	// distributions ship, keyboard-interactive sign-in asks PAM, and PAM asks
	// for the account's password.
	pw := sshdPasswordAlone(s)
	switch {
	case pw.Alone == "":
		r.check(h.Name, checkSSHPasswords, "skip", "not checked: "+pw.Why)
	case pw.Alone == "yes":
		byPassword, byKbd := false, false
		for _, w := range pw.Ways {
			byPassword = byPassword || w == "password"
			byKbd = byKbd || w == "keyboard-interactive"
		}
		title := "The SSH server on " + h.Name + " is set to take passwords"
		how, set := "", "`PasswordAuthentication no`"
		substance := []string{"PasswordAuthentication yes on " + h.Name}
		switch {
		case byKbd && !byPassword:
			title = "The SSH server on " + h.Name + " takes a password through keyboard-interactive sign-in"
			how = "`PasswordAuthentication no` alone does not stop this: with UsePAM yes, keyboard-interactive sign-in hands the question to PAM, and PAM asks for the account's password. "
			set = "`KbdInteractiveAuthentication no`"
			substance = []string{"a password is enough through keyboard-interactive sign-in on " + h.Name}
		case byKbd:
			how = "A password gets in a second way too: with UsePAM yes, keyboard-interactive sign-in hands the question to PAM, and PAM asks for the account's password. Turning off PasswordAuthentication alone would leave that open. "
			set = "`PasswordAuthentication no` and `KbdInteractiveAuthentication no`"
		}
		if byKbd {
			set += " (leave UsePAM as it is; other things on the system need it)"
		}
		r.check(h.Name, checkSSHPasswords, "fail", "a password alone signs in: "+pw.Said)
		r.harden("S2", Finding{
			Key: "ssh/" + h.Name + "/password-setting", Host: h.Name, Category: "access", Severity: bump("medium", h.Criticality, "high"),
			Title: title,
			Detail: "On " + h.Name + ", a password alone is enough to sign in over SSH: " + pw.Said + ". " + how + "sshd uses the first value it meets, and the files in /etc/ssh/sshd_config.d are read where the main file's Include line stands, so a file there can decide against the main file. " +
				"A password can be guessed, and programs on the internet and on infected devices guess all day; a key cannot be guessed." + sshdLimit,
			Recommendation: "First make sure you can sign in to " + h.Name + " with a key from every device you use. Then set " + set + " in the file named above, or in a file of /etc/ssh/sshd_config.d whose name sorts before it. " + sshdReload,
			Evidence:       ev,
			Facts:          map[string]string{"password_through": strings.Join(pw.Ways, ",")},
			Substance:      substance,
		})
	default:
		note := "a password alone does not sign in: " + pw.Said
		if len(pw.Match) > 0 {
			note += "; a Match block lets a password in for some sign-ins (" + listLimit(pw.Match, 3) + ")"
			r.harden("S2", Finding{
				Key: "ssh/" + h.Name + "/password-match", Host: h.Name, Category: "access", Severity: "low",
				Title: "A Match block lets some sign-ins to " + h.Name + " use a password",
				Detail: "For sign-ins in general a password alone does not sign in to " + h.Name + " over SSH (" + pw.Said + "). A Match block makes an exception: " + strings.Join(pw.Match, "; ") + ". " +
					"whitehat reads that the exception is there, not whom it is for: the conditions of a Match block are not collected, nor which lines stand in the same block." + sshdLimit,
				Recommendation: "Look at the Match block in that file. If the exception is for an address or account you chose, say you expect this. If not, remove the line. " + sshdReload,
				Evidence:       ev,
				Substance:      []string{"PasswordAuthentication yes in a Match block on " + h.Name},
			})
		}
		r.check(h.Name, checkSSHPasswords, "pass", note)
	}

	// S3: root does not sign in. Proxmox VE's cluster needs root to sign in
	// with a key, so there only "yes" (root with a password) fails.
	root := sshdSetting(s, "permitrootlogin")
	rootOK := root.Value == "no" || proxmox && root.Value != "yes"
	switch {
	case root.Value == "":
		r.check(h.Name, checkSSHRoot, "skip", "not checked: "+root.Why)
	case !rootOK:
		how := "root can sign in over SSH with a key"
		if root.Value == "yes" {
			how = "root can sign in over SSH, with a password too where the server takes passwords"
		}
		r.check(h.Name, checkSSHRoot, "fail", root.where("PermitRootLogin"))
		rec := "Sign in as an ordinary account and use sudo. When that works, set `PermitRootLogin no` in the file named above, or in a file of /etc/ssh/sshd_config.d whose name sorts before it. "
		if proxmox {
			rec = "Proxmox VE needs root to sign in with a key between the nodes of a cluster, so set `PermitRootLogin prohibit-password`, not `no`, in the file named above. "
		}
		r.harden("S3", Finding{
			Key: "ssh/" + h.Name + "/root-login", Host: h.Name, Category: "access", Severity: bump("medium", h.Criticality, "high"),
			Title:          "root can sign in to " + h.Name + " over SSH",
			Detail:         "On " + h.Name + ", " + root.where("PermitRootLogin") + ", so " + how + ". root exists on every Linux system, so it is the account guessed first, and whoever signs in as root needs no second step to own the machine." + sshdLimit,
			Recommendation: rec + sshdReload,
			Evidence:       ev,
			Facts:          map[string]string{"permitrootlogin": root.Value},
			Substance:      []string{"PermitRootLogin " + root.Value + " on " + h.Name},
		})
	default:
		note := root.where("PermitRootLogin")
		if proxmox && root.Value != "no" {
			note += "; on Proxmox VE that passes, because its cluster needs root to sign in with a key"
		}
		back := someWith(root.Some, "yes")
		if !proxmox {
			back = someWith(root.Some, "yes", "prohibit-password", "without-password", "forced-commands-only")
		}
		if len(back) > 0 {
			note += "; a Match block lets root in for some sign-ins (" + listLimit(back, 3) + ")"
			r.harden("S3", Finding{
				Key: "ssh/" + h.Name + "/root-login-match", Host: h.Name, Category: "access", Severity: "low",
				Title: "A Match block lets root sign in to " + h.Name + " for some sign-ins",
				Detail: "For sign-ins in general, " + root.where("PermitRootLogin") + " on " + h.Name + ". A Match block makes an exception: PermitRootLogin " + strings.Join(back, "; ") + ". " +
					"whitehat reads that the exception is there, not whom it is for: the conditions of a Match block are not collected." + sshdLimit,
				Recommendation: "Look at the Match block in that file. If the exception is for an address you chose (a backup server, for example), say you expect this. If not, remove the line. " + sshdReload,
				Evidence:       ev,
				Substance:      []string{"PermitRootLogin in a Match block on " + h.Name},
			})
		}
		r.check(h.Name, checkSSHRoot, "pass", note)
	}

	// S4: no empty passwords, no environment from the user. OpenSSH's default
	// for both is no, so this fails only when a file says yes.
	var bad, unknown, fine, substance []string
	for _, k := range []struct{ keyword, name, why string }{
		{"permitemptypasswords", "PermitEmptyPasswords", "an account without a password can then sign in with no password at all"},
		{"permituserenvironment", "PermitUserEnvironment", "a user can then set variables for the server's own sign-in process and get round its restrictions"},
	} {
		a := sshdSetting(s, k.keyword)
		switch {
		case a.Value == "":
			unknown = append(unknown, a.Why)
		case a.Value == "yes":
			bad = append(bad, a.where(k.name)+": "+k.why)
			substance = append(substance, k.name+" yes on "+h.Name)
		default:
			note := a.where(k.name)
			if on := someWith(a.Some, "yes"); len(on) > 0 {
				note += " (a Match block says yes for some sign-ins: " + listLimit(on, 3) + ")"
			}
			fine = append(fine, note)
		}
	}
	switch {
	case len(bad) > 0:
		r.check(h.Name, checkSSHUnsafe, "fail", strings.Join(bad, "; "))
		detail := "On " + h.Name + ":\n- " + strings.Join(bad, "\n- ")
		if len(unknown) > 0 {
			detail += "\nThe other of the two settings was not checked: " + unknown[0] + "."
		}
		r.harden("S4", Finding{
			Key: "ssh/" + h.Name + "/unsafe-settings", Host: h.Name, Category: "access", Severity: bump("high", h.Criticality, "critical"),
			Title:          "The SSH server on " + h.Name + " allows what OpenSSH switches off by default",
			Detail:         detail + "\nOpenSSH's own default for both settings is no, so somebody set this." + sshdLimit,
			Recommendation: "In the file named above, set the setting to `no` or remove the line. " + sshdReload,
			Evidence:       ev,
			Substance:      substance,
		})
	case len(unknown) > 0:
		r.check(h.Name, checkSSHUnsafe, "skip", "not checked: "+unknown[0])
	default:
		r.check(h.Name, checkSSHUnsafe, "pass", strings.Join(fine, "; "))
	}
}
