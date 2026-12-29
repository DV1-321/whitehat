package assess

import (
	"regexp"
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
	chains := map[string][]map[string]string{}
	for _, row := range s.Rows("iptables") {
		if strings.HasPrefix(row["chain"], "ufw-") {
			ufw = true
		}
		chains[row["chain"]] = append(chains[row["chain"]], row)
		if row["chain"] != "INPUT" {
			continue
		}
		rules++
		// A chain that refuses what no rule lets in is a firewall, and so is
		// a rule that refuses whatever reaches it, in INPUT or in a chain of
		// the owner's that INPUT hands everything to. A rule that refuses one
		// address, one port or only ping is not: whitehat writes such rules
		// itself when it blocks an address, and the rest of the computer
		// stays open.
		switch {
		case refuses(row["policy"]):
			denies = true
		case refuses(row["target"]) && !refusesAll(row):
			narrow++
		}
	}
	denies = denies || refusesIn(chains, "INPUT", map[string]bool{})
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
	case rules == 0 && nftLoaded(s):
		// No rule of the older kind at all, and the kernel has nftables
		// loaded: rules set by hand with nft, or by a program that uses it,
		// would not show, on a server and in a container alike.
		r.check(h.Name, "firewall", "skip", "not checked: nftables is loaded on this host and no iptables rule is there, so a firewall set with nft cannot be read; check with: sudo nft list ruleset")
	default:
		detail := "No iptables rule on " + h.Name + " blocks incoming traffic, and none of the UFW, nftables or firewalld services is active. Every listening port is then reachable by any machine that can reach the host."
		if narrow > 0 {
			detail = "The only iptables rules on " + h.Name + " that block incoming traffic block single addresses, ports or kinds of traffic, and none of the UFW, nftables or firewalld services is active. Every other listening port is then reachable by any machine that can reach the host."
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

// rejectRe is the source ports osquery shows for a REJECT rule that names TCP
// and nothing else: see refusesAll.
var rejectRe = regexp.MustCompile(`^[0-8]:0$`)

// refusesAll says whether an iptables rule that turns traffic away does so
// for whoever connects to whichever TCP port, as osquery shows the rule:
//
//   - Protocol 0 is all of them, 6 is TCP. A rule for ping or for UDP alone
//     leaves the services that listen on TCP open.
//   - "Any" address is 0.0.0.0 with the mask 0.0.0.0, and "all but this one"
//     has a "!" before the address. All but one source is as good as all. All
//     but one destination is not: that one is this computer's own address.
//   - Every port is 0:65535. For a rule that names TCP and no port, osquery
//     reads the next bytes of the rule as ports, which are those of what it
//     does: 65535:65535 and 0:0 for DROP, and the kind of answer for REJECT.
//
// What osquery does not show is any other condition of a rule, such as "only
// packets of no known connection": such a rule passes for one without it. For
// the same reason the rules before it are not asked whether they let
// everything in already: "accept what belongs to an open connection", which
// nearly every firewall starts with, reads here as "accept everything".
func refusesAll(row map[string]string) bool { return forAll(row, true) }

// refusesIn says whether a chain has a rule that refuses whatever reaches it,
// or hands all of it to another chain that has one. The owner's own chains
// are followed; seen keeps a chain that leads back to itself from going round.
func refusesIn(chains map[string][]map[string]string, name string, seen map[string]bool) bool {
	if seen[name] {
		return false
	}
	seen[name] = true
	for _, row := range chains[name] {
		t := row["target"]
		switch {
		case refuses(t):
			if refusesAll(row) {
				return true
			}
		case t != "" && len(chains[t]) > 0 && forAll(row, false) && refusesIn(chains, t, seen):
			return true
		}
	}
	return false
}

// forAll says whether a rule is for whoever connects to whichever TCP port.
// leftover is whether the rule turns traffic away, so that the ports osquery
// shows for one that names TCP and no port are known (see refusesAll).
func forAll(row map[string]string, leftover bool) bool {
	anyone := func(v string) bool { return v == "" || v == "0.0.0.0" || v == "0" }
	if !strings.HasPrefix(row["src_ip"], "!") && !(anyone(row["src_ip"]) && anyone(row["src_mask"])) {
		return false
	}
	if !anyone(row["dst_ip"]) || !anyone(row["dst_mask"]) {
		return false
	}
	from, to := row["src_port"], row["dst_port"]
	// Port 0 is no port a program listens on, so 1:65535 is every port too.
	every := func(v string) bool { return v == "" || v == "0" || v == "0:65535" || v == "1:65535" }
	switch row["protocol"] {
	case "", "0", "6":
		if every(from) && every(to) {
			return true
		}
		return leftover && row["protocol"] == "6" && to == "0:0" &&
			(row["target"] == "DROP" && from == "65535:65535" || row["target"] == "REJECT" && rejectRe.MatchString(from))
	}
	return false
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

// nftLoaded reports whether the kernel of a Linux host has nftables loaded
// (the module nf_tables), which is where rules set with nft live.
func nftLoaded(s *snapshot.Snapshot) bool {
	for _, m := range s.Rows("kernel_modules") {
		if m["name"] == "nf_tables" {
			return true
		}
	}
	return false
}
