package assess

import (
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// windowsBanner reports a host that shows no warning notice before sign-in.
// A notice stops nobody, so the finding is informational: its value is legal
// (it removes "I did not know I was not allowed") and it is a CIS baseline
// item. Snapshots from older collectors do not have the table and are skipped.
func (r *run) windowsBanner(h charter.Host, s *snapshot.Snapshot) {
	t, ok := s.Tables["login_banner"]
	if !ok {
		return
	}
	for _, row := range t.Rows {
		if strings.EqualFold(row["name"], "legalnoticetext") && strings.TrimSpace(row["data"]) != "" {
			r.check(h.Name, "sign-in notice", "pass", "a warning notice is shown before sign-in")
			return
		}
	}
	r.check(h.Name, "sign-in notice", "fail", "no warning notice is shown before sign-in")
	r.add(Finding{
		Key: "banner/" + h.Name, Host: h.Name, Category: "deterrence", Severity: "info",
		Title:  h.Name + " shows no warning notice before sign-in",
		Detail: "A sign-in notice tells anyone at the sign-in screen that the machine is private and that use is monitored. It does not stop an attacker. Its value is legal: it removes the claim of not knowing access was forbidden.",
		Recommendation: "On " + h.Name + ", open Local Security Policy (secpol.msc), Local Policies, Security Options, and fill in \"Interactive logon: Message title\" and \"Message text\", for example: \"Private system. Authorised use only. Activity is logged.\" " +
			"Windows Home has no Local Security Policy; set the legalnoticecaption and legalnoticetext values under HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System instead.",
		Evidence: []string{r.snapEv(s, "login_banner")},
		Fixes:    []Fix{{"signin-notice", "default"}},
	})
}
