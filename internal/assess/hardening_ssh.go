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
var sshdDefaults = map[string]string{"passwordauthentication": "yes", "permitrootlogin": "prohibit-password", "permitemptypasswords": "no", "permituserenvironment": "no"}

var sshdKnown = map[string]map[string]bool{
	"passwordauthentication": {"yes": true, "no": true},
	"permitemptypasswords":   {"yes": true, "no": true},
	"permituserenvironment":  {"yes": true, "no": true},
	"permitrootlogin":        {"yes": true, "no": true, "prohibit-password": true, "without-password": true, "forced-commands-only": true},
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
	if !sshdKnown[keyword][a.Value] {
		return sshdAnswer{Why: a.File + " gives " + keyword + " a value whitehat does not know"}
	}
	a.Some = uniq(a.Some)
	return a
}

// sshdPasswords says whether the files of an SSH server let a password be
// enough to sign in: "yes", "no", or "" with the reason it is not known. It
// is the answer of the check checkSSHPasswords without that check's
// conditions (a fresh inventory taken with administrator rights, an SSH
// server that listens); a caller that compares it with something else should
// read that check's status too.
func sshdPasswords(s *snapshot.Snapshot) (answer, why string) {
	a := sshdSetting(s, "passwordauthentication")
	return a.Value, a.Why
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
	pw := sshdSetting(s, "passwordauthentication")
	switch {
	case pw.Value == "":
		r.check(h.Name, checkSSHPasswords, "skip", "not checked: "+pw.Why)
	case pw.Value == "yes":
		r.check(h.Name, checkSSHPasswords, "fail", pw.where("PasswordAuthentication"))
		r.harden("S2", Finding{
			Key: "ssh/" + h.Name + "/password-setting", Host: h.Name, Category: "access", Severity: bump("medium", h.Criticality, "high"),
			Title: "The SSH server on " + h.Name + " is set to take passwords",
			Detail: "On " + h.Name + ", " + pw.where("PasswordAuthentication") + ". sshd uses the first value it meets, and the files in /etc/ssh/sshd_config.d are read where the main file's Include line stands, so a file there can decide against the main file. " +
				"A password can be guessed, and programs on the internet and on infected devices guess all day; a key cannot be guessed." + sshdLimit,
			Recommendation: "First make sure you can sign in to " + h.Name + " with a key from every device you use. Then set `PasswordAuthentication no` in the file named above, or in a file of /etc/ssh/sshd_config.d whose name sorts before it. " + sshdReload,
			Evidence:       ev,
			Substance:      []string{"PasswordAuthentication yes on " + h.Name},
		})
	default:
		note := pw.where("PasswordAuthentication") + "; sign-in by keyboard-interactive (PAM) is a separate setting and is not read"
		if on := someWith(pw.Some, "yes"); len(on) > 0 {
			note += "; a Match block turns passwords back on for some sign-ins (" + listLimit(on, 3) + ")"
			r.harden("S2", Finding{
				Key: "ssh/" + h.Name + "/password-match", Host: h.Name, Category: "access", Severity: "low",
				Title: "A Match block lets some sign-ins to " + h.Name + " use a password",
				Detail: "For sign-ins in general the SSH server on " + h.Name + " takes no passwords (" + pw.where("PasswordAuthentication") + "). A Match block makes an exception: PasswordAuthentication " + strings.Join(on, "; ") + ". " +
					"whitehat reads that the exception is there, not whom it is for: the conditions of a Match block are not collected." + sshdLimit,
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
