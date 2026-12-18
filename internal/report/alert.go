package report

import (
	"sort"
	"strings"

	"whitehat/internal/assess"
)

// A sign of compromise is a finding that says something happened on a host
// that an intruder typically does, as opposed to a weakness an intruder could
// use. Each one alone has innocent explanations (an installer ran from a
// temporary folder; you added an administrator yourself), so one sign is a
// warning. Two or more different signs on the same host are treated as a
// likely compromise and get the alert, and so is contact with a botnet's
// command server alone (strong, below).
//
// This is a rule, not a measured probability: whitehat cannot say "99%
// certain". It also sees only what the last collection brought back, so it
// is not a live intrusion detector.
var signs = map[string]string{
	"events/malware":        "malware was detected and an action on it failed",
	"events/log-cleared":    "an event log was cleared",
	"events/service-path":   "a service was installed from a temporary or per-user folder",
	"events/protection-off": "antivirus protection was turned off with no other antivirus on",
	"exposure/temp-path":    "a program is listening on the network from a temporary folder",
	"change/admins":         "a new administrator account appeared",
	"change/ssh-keys":       "a new SSH login key appeared",
	// Decoys (whitehat decoy): nothing legitimate touches one.
	"decoy/touched": "a decoy file was changed or deleted",
	"decoy/read":    "a decoy file was read",
	"decoy/signin":  "someone tried to sign in to the decoy account, or it was enabled or changed",
}

// Contact with an address on a list of known attackers (assess, badaddr.go).
// A botnet's command server is listed only once abuse.ch has seen the malware
// talk to it, and a program talks to one only to take its orders, so that one
// sign alone is a likely compromise. A range of the DROP list is the network
// of criminals as a whole, which other traffic can reach by chance (an
// advertisement, a scan answered), so it counts as one sign like the others.
const (
	botnetSign = "this computer was in contact with a botnet's command server"
	dropSign   = "this computer was in contact with a network run by criminals"
)

// strong are the signs that alone make a likely compromise.
var strong = map[string]bool{botnetSign: true}

// signOf returns the plain description if the finding is a sign of compromise.
func signOf(f assess.Finding) string {
	parts := strings.Split(f.Key, "/") // category/host/subject
	if len(parts) < 3 {
		return ""
	}
	if parts[0] == "badaddr" {
		switch f.Facts["list"] {
		case "feodo":
			return botnetSign
		case "drop", "drop6":
			return dropSign
		}
		return ""
	}
	what := signs[parts[0]+"/"+parts[len(parts)-1]]
	if what == "" {
		return ""
	}
	if strings.HasSuffix(f.Key, "/malware") && (f.Facts["failed_actions"] == "" || f.Facts["failed_actions"] == "0") {
		return "" // found and dealt with: the antivirus did its job
	}
	return what
}

// eachTime are findings that are not counted among the signs above, since
// each has everyday causes, but that are about someone or something acting on
// a host: a sign-in from an address nobody knows, refused sign-ins, a new
// account, a program set to start from a temporary folder, small signs adding
// up. What the owner expects of one is true of what it shows that day and of
// nothing it shows later.
var eachTime = map[string]bool{
	"ssh/unknown-source":   true,
	"events/failed-logons": true,
	"change/users":         true,
	"autostart/temp":       true,
	"pattern/slow":         true,
}

// perShowing reports whether the owner's answer about f can only speak for
// what f shows now: never "always expect this here".
func perShowing(f assess.Finding) bool {
	if signOf(f) != "" {
		return true
	}
	parts := strings.Split(f.Key, "/") // category/host/subject
	return len(parts) >= 3 && eachTime[parts[0]+"/"+parts[len(parts)-1]]
}

// HostAlert is the set of signs seen on one host.
type HostAlert struct {
	Host  string
	Signs []string // plain descriptions, sorted
}

// Compromise sorts the hosts that show signs of compromise into those with
// two or more different signs, or one strong one (likely), and those with one
// (warning).
func Compromise(findings []assess.Finding) (likely, warning []HostAlert) {
	by := map[string]map[string]bool{}
	for _, f := range findings {
		if what := signOf(f); what != "" {
			if by[f.Host] == nil {
				by[f.Host] = map[string]bool{}
			}
			by[f.Host][what] = true
		}
	}
	hosts := make([]string, 0, len(by))
	for h := range by {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		a := HostAlert{Host: h}
		for what := range by[h] {
			a.Signs = append(a.Signs, what)
		}
		sort.Strings(a.Signs)
		if len(a.Signs) >= 2 || strong[a.Signs[0]] {
			likely = append(likely, a)
		} else {
			warning = append(warning, a)
		}
	}
	return likely, warning
}
