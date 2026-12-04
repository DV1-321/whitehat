package assess

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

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
// 30 days by kind; no name, address or line leaves the host. A password that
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
	for _, row := range s.Rows("ssh_signins") {
		n, _ := strconv.Atoi(row["n"])
		switch row["kind"] {
		case "log-start":
			if d := day(row["first"]); d != "" {
				span = "since " + d + ", which is as far back as the server's log goes"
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

	if passwords {
		r.check(h.Name, "SSH sign-in", "fail", fmt.Sprintf("passwords are asked for (%d accepted, %d refused %s)", accepted, failed, span))
		sev := "medium"
		if failed >= failedSignInLimit || len(accounts) > 0 {
			sev = "high"
		}
		detail := fmt.Sprintf("The SSH server on %s recorded %s accepted and %s refused %s, most recently on %s, and %s by key. "+
			"So a password is enough to sign in over SSH. Programs on the internet and on infected devices guess passwords all day, lately also for accounts named after AI agents. "+
			"The agent reads the counts only: not which account, not from where.",
			h.Name, plural(accepted, "password sign-in", "password sign-ins"), plural(failed, "password", "passwords"), span, last, plural(byKey, "sign-in", "sign-ins"))
		if failed >= failedSignInLimit {
			detail += fmt.Sprintf(" %d refused passwords is more than mistyping explains.", failed)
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
		rec += "Then, in C:\\ProgramData\\ssh\\sshd_config, set `PasswordAuthentication no` and restart the service (`Restart-Service sshd` in an elevated PowerShell). Sign in once more from a second window before closing the first."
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
		r.check(h.Name, "SSH sign-in", "skip", "whether passwords are accepted is not read on "+s.Platform+" in this version")
	}
	if len(accounts) == 0 {
		return
	}
	why := "No password was accepted or refused there " + span + ", but the setting itself is not read."
	if !counted {
		why = "Whether a password is enough to sign in was not checked on this host."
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
