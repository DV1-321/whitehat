package assess

import (
	"sort"
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

const checkFirewallDefault = "firewall default for incoming traffic"

// linuxFirewallDefault says whether the firewall of a Linux host drops
// incoming traffic that no rule allows. The firewall check next to it
// (linuxFirewall) passes as soon as any UFW rule is loaded, also when UFW's
// own default lets everything in; this one reads that default.
//
// With UFW it reads DEFAULT_INPUT_POLICY from /etc/default/ufw. Without UFW
// it reads the policy of the INPUT chain that iptables reports. Rules kept in
// nftables or firewalld cannot be read here, and the check then says so.
//
// What it does not prove: the default says nothing about the rules. A firewall
// that drops by default and has a rule "allow everything" lets everything in.
func (r *run) linuxFirewallDefault(h charter.Host, s *snapshot.Snapshot) {
	const name = checkFirewallDefault
	if !r.hardReady(h, s, name) {
		return
	}
	if !s.Has("iptables") {
		r.check(h.Name, name, "skip", "not checked: the packet filter rules were not collected")
		return
	}
	var ufwLoaded, drops bool
	policy, inputRows := "", 0
	for _, row := range s.Rows("iptables") {
		if strings.HasPrefix(row["chain"], "ufw-") {
			ufwLoaded = true
		}
		if row["chain"] != "INPUT" {
			continue
		}
		inputRows++
		if policy == "" {
			policy = strings.ToUpper(row["policy"])
		}
		if t := row["target"]; t == "DROP" || t == "REJECT" {
			drops = true
		}
	}
	var managers []string
	for _, u := range s.Rows("services") {
		for _, m := range []string{"ufw", "nftables", "firewalld"} {
			if u["id"] == m+".service" && strings.EqualFold(u["active_state"], "active") {
				managers = append(managers, m)
			}
		}
	}
	sort.Strings(managers)
	ufwService := false
	for _, m := range managers {
		ufwService = ufwService || m == "ufw"
	}

	if ufwLoaded || ufwService {
		value, why := ufwDefault(s)
		switch {
		case why != "":
			r.check(h.Name, name, "skip", "not checked: "+why)
		case value == "accept":
			detail := "UFW is set up on " + h.Name + ", and /etc/default/ufw says DEFAULT_INPUT_POLICY ACCEPT: what no rule speaks about is let in. The firewall is then on in name only, and every listening port can be reached by any machine that can reach the host."
			if !ufwLoaded {
				detail += " One caveat: UFW's rules cannot be read on this host (they are kept in nftables), so whitehat sees the setting and not whether UFW is switched on. If it is off, nothing is filtered at all."
			}
			r.check(h.Name, name, "fail", "/etc/default/ufw says DEFAULT_INPUT_POLICY ACCEPT")
			ev := []string{r.snapEv(s, "ufw_defaults"), r.snapEv(s, "iptables")}
			if s.Has("services") {
				ev = append(ev, r.snapEv(s, "services"))
			}
			r.harden("F4", Finding{
				Key: "firewall/" + h.Name + "/default-incoming", Host: h.Name, Category: "firewall", Severity: bump("medium", h.Criticality, "high"),
				Title:          "The firewall on " + h.Name + " lets incoming traffic in by default",
				Detail:         detail,
				Recommendation: "On " + h.Name + ", first allow what you need, SSH before anything else or you lock yourself out (`sudo ufw allow OpenSSH`). Then `sudo ufw default deny incoming` and `sudo ufw reload`. `sudo ufw status verbose` shows the default afterwards.",
				Evidence:       ev,
				Substance:      []string{"UFW lets incoming traffic in by default on " + h.Name},
			})
		case value != "drop" && value != "reject":
			r.check(h.Name, name, "skip", "not checked: /etc/default/ufw gives DEFAULT_INPUT_POLICY no value whitehat knows")
		case !ufwLoaded:
			r.check(h.Name, name, "skip", "not checked: /etc/default/ufw says "+strings.ToUpper(value)+", but UFW's rules cannot be read on this host (they are kept in nftables), so whether UFW is switched on is not known; check with: sudo ufw status verbose")
		case policy == "ACCEPT":
			r.check(h.Name, name, "skip", "not checked: /etc/default/ufw says "+strings.ToUpper(value)+", but the loaded INPUT chain has the policy ACCEPT; UFW may not have been reloaded since the file changed")
		default:
			r.check(h.Name, name, "pass", "UFW's rules are loaded and /etc/default/ufw says DEFAULT_INPUT_POLICY "+strings.ToUpper(value))
		}
		return
	}
	switch {
	case inputRows > 0 && policy == "DROP":
		r.check(h.Name, name, "pass", "the INPUT chain has the policy DROP")
	case drops:
		r.check(h.Name, name, "skip", "not checked: the INPUT chain has the policy "+orUnknown(policy)+" and a rule that drops or rejects; whether that rule catches everything the others do not allow cannot be read from the rule list")
	case len(managers) > 0:
		r.check(h.Name, name, "skip", "not checked: the "+strings.Join(managers, " and ")+" service is active, but its rules cannot be read on this host (it uses nftables); check with: sudo nft list ruleset")
	default:
		r.check(h.Name, name, "skip", "not judged by itself: no host firewall was seen at all, which the firewall check reports")
	}
}

// ufwDefault reads what the collector wrote about /etc/default/ufw: "drop",
// "reject", "accept", "other" or "unset", or why it is not known.
func ufwDefault(s *snapshot.Snapshot) (value, why string) {
	t, ok := s.Tables["ufw_defaults"]
	switch {
	case !ok:
		return "", "this inventory is from a collector that does not read /etc/default/ufw; collect again"
	case t.Error != "":
		return "", "/etc/default/ufw could not be read"
	}
	if why := configProblem(t.Rows); why != "" {
		return "", why
	}
	for _, row := range t.Rows {
		if row["keyword"] == "default_input_policy" {
			value = row["value"]
		}
	}
	if value == "" || value == "unset" {
		return "", "/etc/default/ufw does not set DEFAULT_INPUT_POLICY"
	}
	return value, ""
}
