package assess

import (
	"sort"
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// The firewall checks read what each host's own firewall reports and never
// change it. A snapshot from an older collector has none of these tables and
// is not judged.

var fwProfiles = []struct{ key, label, ps string }{
	{"DomainProfile", "Domain", "Domain"},
	{"StandardProfile", "Private", "Private"},
	{"PublicProfile", "Public", "Public"},
}

// windowsFirewall reports a Windows Firewall profile that is off or lets every
// incoming connection through. Single rules are collected for the change
// history but not judged: osquery does not show which Store app a rule is
// limited to, so a rule that looks open to everything usually is not.
func (r *run) windowsFirewall(h charter.Host, s *snapshot.Snapshot) {
	if !s.Has("firewall_profiles") {
		return
	}
	// A Group Policy value wins over the local one.
	local, policy := map[string]string{}, map[string]string{}
	for _, row := range s.Rows("firewall_profiles") {
		key := row["key"]
		id := key[strings.LastIndex(key, `\`)+1:] + "/" + row["name"]
		if strings.Contains(strings.ToLower(key), `\policies\`) {
			policy[id] = strings.TrimSpace(row["data"])
		} else {
			local[id] = strings.TrimSpace(row["data"])
		}
	}
	get := func(profile, name string) string {
		if v, ok := policy[profile+"/"+name]; ok {
			return v
		}
		return local[profile+"/"+name]
	}
	var others, products []string
	for _, p := range s.Rows("security_products") {
		products = append(products, p["name"]+" ("+strings.ToLower(p["type"])+", "+strings.ToLower(orUnknown(p["state"]))+")")
		if strings.EqualFold(p["type"], "Firewall") && strings.EqualFold(p["state"], "On") && !strings.Contains(strings.ToLower(p["name"]), "windows") {
			others = append(others, p["name"])
		}
	}
	sort.Strings(products)
	var off, open, fix []string
	known := 0
	for _, p := range fwProfiles {
		switch get(p.key, "EnableFirewall") {
		case "":
			continue
		case "0":
			off = append(off, p.label)
			fix = append(fix, "Set-NetFirewallProfile -Profile "+p.ps+" -Enabled True")
		}
		known++
		if get(p.key, "DefaultInboundAction") == "1" {
			open = append(open, p.label)
			fix = append(fix, "Set-NetFirewallProfile -Profile "+p.ps+" -DefaultInboundAction Block")
		}
	}
	ev := []string{r.snapEv(s, "firewall_profiles")}
	if s.Has("security_products") {
		ev = append(ev, r.snapEv(s, "security_products"))
	}
	switch {
	case known == 0:
		r.check(h.Name, "firewall", "skip", "the Windows Firewall settings could not be read")
	case len(off) == 0 && len(open) == 0:
		note := "Windows Firewall is on for every network type and blocks incoming connections by default"
		if len(products) > 0 {
			note += "; registered products: " + strings.Join(products, ", ")
		}
		r.check(h.Name, "firewall", "pass", note)
	default:
		var parts []string
		if len(off) > 0 {
			parts = append(parts, "Windows Firewall is off for these network types: "+strings.Join(off, ", ")+".")
		}
		if len(open) > 0 {
			parts = append(parts, "Incoming connections are allowed by default (instead of blocked) for: "+strings.Join(open, ", ")+".")
		}
		sev := bump("high", h.Criticality, "critical")
		if len(others) > 0 {
			sev = "medium"
			parts = append(parts, "Another firewall product reports that it is on ("+strings.Join(others, ", ")+"), which may be why. The agent cannot read that product's rules.")
		}
		r.check(h.Name, "firewall", "fail", strings.Join(parts, " "))
		r.add(Finding{
			Key: "firewall/" + h.Name, Host: h.Name, Category: "firewall", Severity: sev,
			Title:  "Windows Firewall is not protecting " + h.Name + " on every network type",
			Detail: strings.Join(parts, " ") + " Windows picks the network type per connection; a laptop on café Wi-Fi uses Public, a home network is usually Private.",
			Recommendation: "On " + h.Name + ", open Windows Security, Firewall & network protection, and turn the firewall on for each network type. " +
				"Or, in PowerShell as administrator: " + strings.Join(fix, "; ") + ". If a setting turns itself back, a Group Policy or another security product is managing it.",
			Evidence: ev,
		})
	}
}

// linuxFirewall reports a Linux host on which no firewall can be seen. osquery
// reads the older iptables interface only, so on a host that uses nftables the
// rules are invisible and the check says so instead of guessing.
func (r *run) linuxFirewall(h charter.Host, s *snapshot.Snapshot) {
	if !s.Has("iptables") {
		return
	}
	var denies, ufw bool
	rules, narrow := 0, 0
	for _, row := range s.Rows("iptables") {
		if strings.HasPrefix(row["chain"], "ufw-") {
			ufw = true
		}
		if row["chain"] != "INPUT" {
			continue
		}
		rules++
		// A chain that refuses what no rule lets in is a firewall, and so is
		// a rule that refuses whatever reaches it. A rule that refuses one
		// address or one port is not: whitehat writes such rules itself when
		// it blocks an address, and the rest of the computer stays open.
		switch {
		case refuses(row["policy"]):
			denies = true
		case !refuses(row["target"]):
		case oneAddressOrPort(row):
			narrow++
		default:
			denies = true
		}
	}
	var managers []string
	for _, u := range s.Rows("services") {
		for _, name := range []string{"ufw", "nftables", "firewalld"} {
			if u["id"] == name+".service" && strings.EqualFold(u["active_state"], "active") {
				managers = append(managers, name)
			}
		}
	}
	sort.Strings(managers)
	ev := []string{r.snapEv(s, "iptables")}
	if s.Has("services") {
		ev = append(ev, r.snapEv(s, "services"))
	}
	switch {
	case denies || ufw:
		note := "incoming traffic is filtered by iptables rules"
		if ufw {
			note = "UFW rules are loaded"
		}
		r.check(h.Name, "firewall", "pass", note)
	case len(managers) > 0:
		r.check(h.Name, "firewall", "skip", "the "+strings.Join(managers, " and ")+" service is active, but its rules cannot be read on this host (it uses nftables); check with: sudo nft list ruleset")
	default:
		detail := "No iptables rule on " + h.Name + " blocks incoming traffic, and none of the UFW, nftables or firewalld services is active. Every listening port is then reachable by any machine that can reach the host."
		if narrow > 0 {
			detail = "The only iptables rules on " + h.Name + " that block incoming traffic block single addresses or ports, and none of the UFW, nftables or firewalld services is active. Every other listening port is then reachable by any machine that can reach the host."
		}
		if rules == 0 {
			detail += " One caveat: the agent cannot read nftables rules, so rules loaded by hand with nft would not show here."
		}
		r.check(h.Name, "firewall", "fail", "no host firewall seen")
		r.add(Finding{
			Key: "firewall/" + h.Name, Host: h.Name, Category: "firewall", Severity: bump("low", h.Criticality, "medium"),
			Title:  "No host firewall was seen on " + h.Name,
			Detail: detail,
			Recommendation: "Check with `sudo nft list ruleset` and `sudo ufw status`. To turn on a simple firewall on Debian or Ubuntu: `sudo apt install ufw`, `sudo ufw default deny incoming`, " +
				"`sudo ufw allow OpenSSH` (do this before the next step, or you lock yourself out of SSH), then `sudo ufw enable`. On Proxmox VE use the built-in firewall (Datacenter, Firewall) instead.",
			Evidence: ev,
		})
	}
}

// refuses says whether an iptables policy or target turns traffic away.
func refuses(v string) bool { return v == "DROP" || v == "REJECT" }

// oneAddressOrPort says whether an iptables rule is for one source or one
// port only, as osquery shows it: a source that is not "any", or a port.
func oneAddressOrPort(row map[string]string) bool {
	all := func(v string) bool { return v == "" || v == "0.0.0.0" || v == "::" || v == "0" }
	if !all(row["src_ip"]) && !all(row["src_mask"]) {
		return true
	}
	return !all(row["dst_port"]) || !all(row["src_port"])
}

// macFirewall reports a Mac whose application firewall is off.
func (r *run) macFirewall(h charter.Host, s *snapshot.Snapshot) {
	if !s.Has("mac_firewall") {
		return
	}
	row := s.First("mac_firewall")
	switch row["global_state"] {
	case "":
		r.check(h.Name, "firewall", "skip", "this version of macOS does not report the firewall state to osquery; check System Settings, Network, Firewall")
	case "0":
		r.check(h.Name, "firewall", "fail", "the macOS firewall is off")
		r.add(Finding{
			Key: "firewall/" + h.Name, Host: h.Name, Category: "firewall", Severity: bump("medium", h.Criticality, "high"),
			Title:          "The macOS firewall is off on " + h.Name,
			Detail:         "The application firewall is off, so any program on " + h.Name + " can accept incoming connections from the network.",
			Recommendation: "On " + h.Name + ", open System Settings, Network, Firewall, and turn it on. Under Options, turn on stealth mode as well.",
			Evidence:       []string{r.snapEv(s, "mac_firewall")},
		})
	default:
		note := "the macOS firewall is on"
		if row["stealth_enabled"] == "1" {
			note += ", with stealth mode"
		}
		r.check(h.Name, "firewall", "pass", note)
	}
}
