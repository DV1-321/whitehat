package assess

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/debver"
	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
)

// How old a feed may get before the report calls it stale.
var staleAfter = map[string]time.Duration{
	"kev":  72 * time.Hour,
	"epss": 72 * time.Hour,
	"osv":  7 * 24 * time.Hour,
	"usn":  7 * 24 * time.Hour,
	"msrc": 35 * 24 * time.Hour,
	// The lists of known attacker addresses: Feodo Tracker changes within
	// hours, the DROP lists within days.
	"feodo": 72 * time.Hour,
	"drop":  7 * 24 * time.Hour,
	"drop6": 7 * 24 * time.Hour,
}

func (r *run) feedStatus() {
	now := r.in.Now
	keys := make([]string, 0, len(r.in.Feeds.Metas))
	for k := range r.in.Feeds.Metas {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ubuntu := r.ubuntuFeeds()
	for _, k := range keys {
		m := r.in.Feeds.Metas[k]
		kind := strings.SplitN(k, "/", 2)[0]
		if kind == "usn" && !ubuntu[k] {
			continue
		}
		fs := FeedStatus{Source: k, FetchedAt: m.FetchedAt, SHA256: m.SHA256, License: m.License, URL: m.URL}
		// Monthly Microsoft documents describe the past and are meant to be old;
		// only the release list can go stale.
		staleable := kind != "msrc" || k == "msrc/updates"
		if lim, ok := staleAfter[kind]; ok && staleable && !m.FetchedAt.IsZero() && now.Sub(m.Asked()) > lim {
			fs.Stale = true
			fs.Note = fmt.Sprintf("last fetched %s ago", now.Sub(m.Asked()).Round(time.Hour))
		}
		if m.LastError != "" {
			fs.Note = strings.TrimSpace(fs.Note + "; last update failed: " + firstN(m.LastError, 120))
		}
		r.res.Feeds = append(r.res.Feeds, fs)
	}
	for _, p := range r.in.Feeds.Problems {
		r.cover("Threat data: " + p + ".")
	}
	for _, f := range r.res.Feeds {
		if f.Stale {
			r.cover(fmt.Sprintf("Threat data %s is stale (%s); run: whitehat feeds update.", f.Source, f.Note))
		}
	}
}

func firstN(s string, n int) string {
	if len(s) > n {
		for n > 0 && !utf8.RuneStart(s[n]) { // not in the middle of a letter
			n--
		}
		return s[:n] + "..."
	}
	return s
}

func (r *run) coverage() {
	c := r.in.Charter
	for _, p := range r.in.SnapshotProblems {
		r.cover("Inventory file not used: " + p)
	}
	for _, h := range c.Hosts {
		s, ok := r.in.Snapshots[h.Name]
		if h.Collector == "none" {
			note := "the charter says this host has no collector"
			if h.ScanOnly() {
				note = "nothing can be installed on a phone or tablet; it is checked only from outside, with whitehat scan"
				r.cover(h.Name + " is a phone or tablet: its software, updates and settings are not checked. Only the ports it answers on are, when a network scan has been run.")
			}
			r.check(h.Name, "inventory", "skip", note)
			continue
		}
		if !ok {
			r.add(Finding{
				Key: "coverage/" + h.Name + "/missing", Host: h.Name, Category: "coverage", Severity: bump("medium", h.Criticality, "high"),
				Title:  h.Name + " has not been read yet",
				Detail: "whitehat has no inventory of " + h.Name + ", so nothing on it was checked.",
				Recommendation: map[string]string{
					"osquery": "If " + h.Name + " is the computer whitehat runs on: press \"Check this computer\" on whitehat's page, or run `whitehat recheck` as administrator (root on Linux and macOS). Otherwise run `whitehat collect -host " + h.Name + "` on " + h.Name + " as administrator and copy the file it writes into this environment's inventory folder.",
					"adb":     "Connect " + h.Name + " by USB cable to the computer that holds this environment, switch USB debugging on, and run `whitehat collect-android -env <this folder> -host " + h.Name + "`.",
					"k8s":     "Set up the pod that reads the cluster: docs/K8S.md. If it is set up, look at why it wrote nothing: kubectl -n whitehat-collector get jobs.",
				}[h.Collector],
				Evidence: []string{"charter:hosts"},
			})
			r.check(h.Name, "inventory", "fail", "no snapshot")
			continue
		}
		age := r.in.Now.Sub(s.CollectedAt)
		maxAge := time.Duration(c.Rules.MaxSnapshotAgeDays) * 24 * time.Hour
		if age > maxAge {
			table := "os_version"
			switch s.Platform {
			case "android":
				table = "props"
			case collect.K8sPlatform:
				table = "k8s_version"
			}
			ev := r.snapEv(s, table)
			r.add(Finding{
				Key: "coverage/" + h.Name + "/stale", Host: h.Name, Category: "coverage", Severity: "medium",
				Title:          fmt.Sprintf("%s's inventory is %d days old", h.Name, int(age.Hours()/24)),
				Detail:         fmt.Sprintf("The newest snapshot for %s was collected %s. The charter allows %d days. Anything that changed since then is not reflected here.", h.Name, s.CollectedAt.Format("2006-01-02"), c.Rules.MaxSnapshotAgeDays),
				Recommendation: "Collect a fresh snapshot on " + h.Name + ".",
				Evidence:       []string{ev, "charter:rules"},
				Facts:          map[string]string{"collected": s.CollectedAt.Format("2006-01-02")},
			})
			r.check(h.Name, "inventory", "fail", "snapshot older than the charter allows")
		} else {
			r.check(h.Name, "inventory", "pass", "collected "+s.CollectedAt.Format("2006-01-02 15:04 UTC"))
		}
	}
	var unknown []string
	for name := range r.in.Snapshots {
		if _, ok := c.Host(name); !ok {
			unknown = append(unknown, name)
		}
	}
	sort.Strings(unknown)
	for _, name := range unknown {
		s := r.in.Snapshots[name]
		r.cover(fmt.Sprintf("A snapshot names host %q, which is not in the charter; it was ignored (%s).", name, s.File))
	}
	// Two snapshots claiming different names but the same hardware.
	byUUID := map[string][]string{}
	for name, s := range r.in.Snapshots {
		if u := s.First("system_info")["uuid"]; u != "" {
			byUUID[u] = append(byUUID[u], name)
		}
	}
	for u, names := range byUUID {
		if len(names) > 1 {
			sort.Strings(names)
			r.cover(fmt.Sprintf("Snapshots for %s report the same hardware UUID %s; one may be mislabeled.", strings.Join(names, " and "), u))
		}
	}
	r.cover("Container images are inventoried but not scanned for vulnerabilities in this version.")
}

func (r *run) collectorIntegrity(h charter.Host, s *snapshot.Snapshot) {
	r.collectorPrivileges(h, s)
	var problems []string
	ev := []string{r.snapEv(s, "osquery_flags")}
	flags := map[string]string{}
	for _, row := range s.Rows("osquery_flags") {
		flags[row["name"]] = row["value"]
	}
	if !s.Has("osquery_flags") {
		problems = append(problems, "the osquery_flags self-check is missing")
	}
	for _, f := range []string{"disable_extensions", "disable_database", "disable_events"} {
		if s.Has("osquery_flags") && flags[f] != "true" {
			problems = append(problems, f+" was "+strconvQuote(flags[f]))
		}
	}
	if s.Has("osquery_flags") && flags["enable_tables"] == "" {
		problems = append(problems, "no table allowlist (enable_tables) was in force")
	}
	minVer := r.in.Charter.Rules.MinOsquery
	if collect.CompareDotted(s.Osquery.Version, minVer) < 0 {
		problems = append(problems, fmt.Sprintf("osquery %s is older than the minimum %s", s.Osquery.Version, minVer))
		ev = append(ev, "charter:rules", r.ruleEv("osquery-minimum",
			"osquery 5.23.1 fixed CVE-2026-54001 (Windows authenticode table, privilege escalation) and CVE-2026-46388 (carver temporary files)",
			"https://github.com/osquery/osquery/releases/tag/5.23.1"))
	}
	for _, w := range s.Warnings {
		if strings.HasPrefix(w, "unsafe-osquery-location") {
			problems = append(problems, "the osquery binary was in a location a non-administrator might change: "+strings.TrimPrefix(w, "unsafe-osquery-location: "))
		}
	}
	if ext := s.First("osquery_info")["extensions"]; ext != "" && ext != "inactive" && ext != "disabled" {
		problems = append(problems, "osquery reported extensions as "+strconvQuote(ext))
		ev = append(ev, r.snapEv(s, "osquery_info"))
	}
	if len(problems) == 0 {
		r.check(h.Name, "collector hardening", "pass", "osquery "+s.Osquery.Version+", extensions off, table allowlist on")
		return
	}
	r.check(h.Name, "collector hardening", "fail", strings.Join(problems, "; "))
	r.add(Finding{
		Key: "collector/" + h.Name, Host: h.Name, Category: "collector", Severity: "high",
		Title:          "The collector on " + h.Name + " did not run with its safeguards",
		Detail:         "This snapshot was collected without the protections the collector normally enforces: " + strings.Join(problems, "; ") + ". Its contents may still be accurate, but the run gave osquery more power than it needs.",
		Recommendation: "Re-run `whitehat collect` with the released binary and osquery " + minVer + " or newer, installed where only administrators can write (Program Files on Windows, a root-owned folder on Linux).",
		Evidence:       ev,
	})
}

// collectorPrivileges flags a snapshot taken without administrator rights.
// Such a run returns partial data, and partial data can read as "all clear".
func (r *run) collectorPrivileges(h charter.Host, s *snapshot.Snapshot) {
	for _, w := range s.Warnings {
		if !strings.HasPrefix(w, "not-elevated") {
			continue
		}
		r.check(h.Name, "collector privileges", "fail", "ran without administrator/root rights; inventory incomplete")
		r.cover("The inventory of " + h.Name + " was collected without administrator/root rights, so every check on it may have missed things.")
		r.add(Finding{
			Key: "collector/" + h.Name + "/privileges", Host: h.Name, Category: "collector", Severity: bump("medium", h.Criticality, "high"),
			Title:          "The inventory of " + h.Name + " is incomplete: the collector ran without administrator rights",
			Detail:         "Without administrator (Windows) or root (Linux) rights, osquery cannot see which program is behind each open port, BitLocker state, or root-only key folders. Checks that passed on " + h.Name + " may have passed only because the data was missing.",
			Recommendation: "Collect again from a PowerShell window opened as administrator (Windows) or as root (Linux).",
			Evidence:       []string{r.snapEv(s, "osquery_info")},
		})
		return
	}
	r.check(h.Name, "collector privileges", "pass", "ran with administrator/root rights")
}

func strconvQuote(s string) string {
	if s == "" {
		return "unset"
	}
	return "\"" + s + "\""
}

type risk struct {
	sev, name, why string
}

// riskyPorts are services that should not be reachable from the network
// unless the owner says so. Severity is for a listener open on all interfaces.
var riskyPorts = map[string]risk{
	"tcp/21":    {"medium", "FTP", "sends logins in clear text"},
	"tcp/23":    {"high", "Telnet", "an unencrypted remote shell"},
	"tcp/111":   {"medium", "rpcbind", "maps RPC services for NFS and helps attackers find more services; disable it if you do not use NFS"},
	"udp/111":   {"medium", "rpcbind", "maps RPC services for NFS and helps attackers find more services; disable it if you do not use NFS"},
	"tcp/2375":  {"critical", "Docker API without TLS", "anyone who can reach it controls the host as root"},
	"tcp/2379":  {"high", "etcd", "holds Kubernetes state and secrets"},
	"tcp/2380":  {"high", "etcd peer", "holds Kubernetes state and secrets"},
	"tcp/3306":  {"medium", "MySQL/MariaDB", "should be reachable only by the programs that use it"},
	"tcp/3389":  {"medium", "Remote Desktop", "has a long history of critical, exploited bugs; keep it off untrusted networks and require Network Level Authentication"},
	"tcp/5432":  {"medium", "PostgreSQL", "should be reachable only by the programs that use it"},
	"tcp/5555":  {"high", "Android Debug Bridge", "gives a full shell on an Android device without a password; turn off wireless debugging"},
	"tcp/5900":  {"high", "VNC", "often has weak or no authentication and no encryption"},
	"tcp/5985":  {"medium", "WinRM (HTTP)", "gives remote PowerShell"},
	"tcp/5986":  {"medium", "WinRM (HTTPS)", "gives remote PowerShell"},
	"tcp/6379":  {"high", "Redis", "often runs without authentication"},
	"tcp/6443":  {"high", "Kubernetes API", "should be reachable only from the machines that manage the cluster"},
	"tcp/8006":  {"medium", "Proxmox web interface", "should be reachable only from trusted networks"},
	"tcp/9200":  {"high", "Elasticsearch", "often runs without authentication"},
	"tcp/10250": {"high", "kubelet", "can run commands in containers"},
	"tcp/11434": {"high", "Ollama", "has no authentication: anyone who reaches it can run, pull and delete models"},
	"tcp/62078": {"low", "iPhone/iPad sync service", "is normally open on Apple phones and tablets and accepts only paired computers; list it in the charter if this is one"},
	"tcp/27017": {"high", "MongoDB", "often runs without authentication"},
}

// bindAllows reports whether a charter listener's bind column covers the
// scope a port was actually found on. Only the two narrow values restrict:
// a port the charter expects on loopback or on the tailnet only is not
// "expected" when it is found listening more widely.
func bindAllows(bind, scope string) bool {
	switch strings.ToLower(strings.TrimSpace(bind)) {
	case "loopback", "localhost", "127.0.0.1", "::1":
		return scope == "loopback"
	case "tailnet", "tailscale":
		return scope == "tailnet"
	}
	return true
}

// runsFromTemp reports whether a program path is in a folder any user can
// write to. Legitimate services are not started from such folders.
func runsFromTemp(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	// On a Mac /tmp and /var are links into /private, and a launch item names
	// the real path. /var/folders holds each account's own temporary files.
	for _, pre := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/", "/private/var/tmp/", "/var/folders/", "/private/var/folders/", "/users/shared/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	for _, mid := range []string{"/appdata/local/temp/", "/windows/temp/", "/users/public/"} {
		if strings.Contains(p, mid) {
			return true
		}
	}
	return false
}

func (r *run) exposure(h charter.Host, s *snapshot.Snapshot, v *HostView) {
	if !s.Has("listening_ports") {
		r.check(h.Name, "network exposure", "skip", "listening ports were not collected")
		return
	}
	seen := map[string]bool{}
	var flagged, temp, unlisted []ListenerView
	sev := ""
	for _, row := range s.Rows("listening_ports") {
		port, _ := strconv.Atoi(row["port"])
		if port <= 0 {
			continue
		}
		proto := map[string]string{"6": "tcp", "17": "udp"}[row["protocol"]]
		if proto == "" {
			continue
		}
		scope := addrScope(row["address"])
		if scope == "loopback" {
			continue
		}
		key := fmt.Sprintf("%s/%d/%s", proto, port, row["address"])
		if seen[key] {
			continue
		}
		seen[key] = true
		lv := ListenerView{Port: port, Proto: proto, Address: row["address"], Scope: scope, Process: row["process"], Path: row["process_path"]}
		wider := ""
		if exp, ok := r.in.Charter.Expected(h.Name, port, proto); ok {
			if bindAllows(exp.Bind, scope) {
				lv.Expected = true
			} else {
				wider = "; the charter expects this port on " + exp.Bind + " only"
			}
		}
		pk := proto + "/" + strconv.Itoa(port)
		if port >= 5900 && port <= 5910 && proto == "tcp" {
			pk = "tcp/5900"
		}
		rk, risky := riskyPorts[pk]
		switch {
		case runsFromTemp(lv.Path):
			// Suspicious whatever the port, and whether or not the charter lists it.
			temp = append(temp, lv)
		case risky && !lv.Expected:
			s2 := rk.sev
			if scope == "tailnet" {
				s2 = lowerSev(s2)
			}
			lv.Risk = rk.name + " " + rk.why + wider
			flagged = append(flagged, lv)
			sev = maxSev(sev, s2)
		case !lv.Expected && (s.Platform != "windows" || wider != ""):
			// Windows opens dozens of system ports by itself; listing them all
			// would bury real findings, so there they go in the host model only.
			lv.Risk = strings.TrimPrefix(wider, "; ")
			unlisted = append(unlisted, lv)
		}
		v.Listeners = append(v.Listeners, lv)
	}
	sort.Slice(v.Listeners, func(i, j int) bool {
		if v.Listeners[i].Port != v.Listeners[j].Port {
			return v.Listeners[i].Port < v.Listeners[j].Port
		}
		return v.Listeners[i].Address < v.Listeners[j].Address
	})
	describe := func(l ListenerView) string {
		proc := l.Process
		if proc == "" {
			proc = "unknown process"
		}
		if l.Path != "" {
			proc += ", " + l.Path
		}
		line := fmt.Sprintf("%d/%s on %s (%s; process %s)", l.Port, l.Proto, l.Address, scopeLabel[l.Scope], proc)
		if l.Risk != "" {
			line += ": " + l.Risk
		}
		return line
	}
	portList := func(ls []ListenerView) (lines, ports []string, facts map[string]string) {
		facts = map[string]string{}
		for _, l := range ls {
			lines = append(lines, describe(l))
			ports = append(ports, strconv.Itoa(l.Port))
			facts["port_"+strconv.Itoa(l.Port)] = l.Address
		}
		return lines, uniq(ports), facts
	}
	const firewallNote = "The agent sees which ports are listening, not firewall rules, so a firewall may already block some of them."
	lpEv := r.snapEv(s, "listening_ports")
	var notes []string
	if len(temp) > 0 {
		lines, ports, facts := portList(temp)
		notes = append(notes, "run from a temporary folder: "+strings.Join(ports, ", "))
		r.add(Finding{
			Key: "exposure/" + h.Name + "/temp-path", Host: h.Name, Category: "exposure", Severity: bump("high", h.Criticality, "critical"),
			Title:  fmt.Sprintf("A program run from a temporary folder is listening on %s on %s", plural(len(ports), "port", "ports"), h.Name),
			Detail: "Services are not normally started from folders that any user can write to. A listener run from one is a common sign of a backdoor or of a tool someone left behind:\n- " + strings.Join(lines, "\n- "),
			Recommendation: "Find out what started it and whether you recognise it (on Linux: `ps -fp PID` and `ls -l /proc/PID/exe`; on Windows: Task Manager, Details tab). " +
				"If you do not recognise it, disconnect " + h.Name + " from the network before investigating further.",
			Skill:    "incident-response",
			Evidence: []string{lpEv},
			Facts:    facts,
		})
	}
	if len(flagged) > 0 {
		lines, ports, facts := portList(flagged)
		notes = append(notes, "risky: "+strings.Join(ports, ", "))
		r.add(Finding{
			Key: "exposure/" + h.Name, Host: h.Name, Category: "exposure", Severity: bump(sev, h.Criticality, "critical"),
			Title:  fmt.Sprintf("%s has %s listening for network connections", h.Name, plural(len(flagged), "risky port", "risky ports")),
			Detail: "These ports are listening on network interfaces and are not listed as expected in the charter. " + firewallNote + "\n- " + strings.Join(lines, "\n- "),
			Recommendation: "For each one, either bind it to 127.0.0.1 (or turn it off) if nothing else needs it, or restrict it with a firewall " +
				"to the machines that do, then add it to Expected listeners in the charter so the agent knows it is intended.",
			Evidence: []string{lpEv, "charter:expected-listeners", r.ruleEv("risky-ports",
				"whitehat's built-in list of services that should not face the network without a reason", "internal/assess/common.go")},
			Facts: facts,
		})
	}
	if len(unlisted) > 0 {
		lines, ports, facts := portList(unlisted)
		notes = append(notes, "not in the charter: "+strings.Join(ports, ", "))
		r.add(Finding{
			Key: "exposure/" + h.Name + "/unlisted", Host: h.Name, Category: "exposure", Severity: bump("low", h.Criticality, "medium"),
			Title:          fmt.Sprintf("%s has %s that the charter does not list", h.Name, plural(len(unlisted), "listening port", "listening ports")),
			Detail:         "These ports are listening on network interfaces, and the charter's Expected listeners table does not cover them. They are not on the built-in list of risky services, but the agent cannot tell an unknown service from an unwanted one. " + firewallNote + "\n- " + strings.Join(lines, "\n- "),
			Recommendation: "Go through the list. Add the ones you recognise and want to Expected listeners in the charter; turn off or investigate the rest.",
			Evidence:       []string{lpEv, "charter:expected-listeners"},
			Facts:          facts,
		})
	}
	if len(notes) == 0 {
		note := fmt.Sprintf("%d network listeners, all listed in the charter", len(v.Listeners))
		if s.Platform == "windows" {
			note = fmt.Sprintf("%d network listeners, none on the risky list or run from a temporary folder (other unlisted Windows ports are shown in the host model only)", len(v.Listeners))
		}
		r.check(h.Name, "network exposure", "pass", note)
		return
	}
	r.check(h.Name, "network exposure", "fail", strings.Join(notes, "; "))
}

var scopeLabel = map[string]string{"any": "all interfaces", "lan": "local network", "tailnet": "Tailscale network only", "public": "public address"}

var tailnet4 = mustCIDR("100.64.0.0/10")
var tailnet6 = mustCIDR("fd7a:115c:a1e0::/48")

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// addrScope classifies a listening address: loopback, any, tailnet, lan or public.
func addrScope(a string) string {
	a = strings.Trim(strings.TrimSpace(a), "[]")
	if i := strings.IndexByte(a, '%'); i >= 0 {
		a = a[:i]
	}
	switch a {
	case "", "*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0":
		return "any"
	}
	ip := net.ParseIP(a)
	if ip == nil {
		return "any"
	}
	switch {
	case ip.IsLoopback():
		return "loopback"
	case tailnet4.Contains(ip) || tailnet6.Contains(ip):
		return "tailnet"
	case ip.IsPrivate() || ip.IsLinkLocalUnicast():
		return "lan"
	case ip.IsUnspecified():
		return "any"
	}
	return "public"
}

// lifecycle flags a Proxmox VE major version that no longer gets security fixes.
func (r *run) lifecycle(h charter.Host, s *snapshot.Snapshot, v *HostView) {
	if v.ProxmoxVersion == "" {
		return
	}
	major := strings.SplitN(v.ProxmoxVersion, ".", 2)[0]
	type eol struct {
		date   time.Time
		source string
		note   string
	}
	ends := map[string]eol{
		"7": {time.Date(2024, 7, 31, 0, 0, 0, 0, time.UTC), "https://pve.proxmox.com/pve-docs/chapter-pve-faq.html#faq-support-table", "Proxmox VE 7 security support ended in July 2024"},
		"8": {time.Date(2026, 8, 31, 0, 0, 0, 0, time.UTC), "https://forum.proxmox.com/threads/proxmox-virtual-environment-9-0-released.169257/", "Proxmox VE 8.4 receives security updates until August 2026 (Proxmox VE 9.0 announcement, 5 Aug 2025)"},
	}
	e, ok := ends[major]
	if n := atoi(major); !ok && n > 0 && n < 7 {
		// Older than the oldest line listed: its support ended earlier still.
		e, ok = eol{time.Time{}, ends["7"].source, "Proxmox VE " + major + " is past its end of support"}, true
	}
	if !ok || r.in.Now.Before(e.date) {
		r.check(h.Name, "proxmox support", "pass", "Proxmox VE "+v.ProxmoxVersion)
		return
	}
	r.check(h.Name, "proxmox support", "fail", "Proxmox VE "+v.ProxmoxVersion+" is past end of support")
	r.add(Finding{
		Key: "lifecycle/" + h.Name + "/proxmox", Host: h.Name, Category: "lifecycle", Severity: bump("high", h.Criticality, "critical"),
		Title:          "Proxmox VE " + major + " on " + h.Name + " no longer receives security updates",
		Detail:         h.Name + " runs Proxmox VE " + v.ProxmoxVersion + ". " + e.note + ". New vulnerabilities in the hypervisor will not be fixed on this version.",
		Recommendation: "Plan the upgrade to the current Proxmox VE major version, following Proxmox's upgrade guide and its pve" + major + "to" + strconv.Itoa(atoi(major)+1) + " checklist script, after a full backup.",
		Evidence:       []string{r.snapEv(s, "deb_packages"), r.ruleEv("proxmox-ve-"+major+"-eol", e.note, e.source)},
		Facts:          map[string]string{"pve_version": v.ProxmoxVersion},
	})
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func (r *run) secureBoot(h charter.Host, s *snapshot.Snapshot) {
	rows := s.Rows("secureboot")
	if len(rows) == 0 {
		r.check(h.Name, "secure boot", "skip", "Secure Boot state not readable (legacy BIOS boot, or no EFI variables)")
		if v := r.res.Hosts[h.Name]; v != nil {
			v.SecureBoot = "unknown"
		}
		return
	}
	on := rows[0]["secure_boot"] == "1"
	if v := r.res.Hosts[h.Name]; v != nil {
		v.SecureBoot = map[bool]string{true: "on", false: "off"}[on]
	}
	if on {
		r.check(h.Name, "secure boot", "pass", "on")
		return
	}
	r.check(h.Name, "secure boot", "fail", "off")
	jewel := len(r.in.Charter.JewelsFor(h.Name, "kernel")) > 0
	sev := "low"
	if jewel {
		sev = "medium"
	}
	ev := []string{r.snapEv(s, "secureboot")}
	if jewel {
		ev = append(ev, "charter:crown-jewels")
	}
	r.add(Finding{
		Key: "kernel/" + h.Name + "/secureboot", Host: h.Name, Category: "kernel", Severity: bump(sev, h.Criticality, "high"),
		Title:          "Secure Boot is off on " + h.Name,
		Detail:         "Secure Boot checks that the boot loader and kernel are signed before they run. With it off, malware that gets administrator rights can install itself below the operating system, where it survives reinstalls of software and is hard to detect.",
		Recommendation: secureBootAdvice(s.Platform),
		Evidence:       ev,
	})
}

// secureBootAdvice gives the steps that fit the host's operating system.
func secureBootAdvice(platform string) string {
	if platform == "windows" {
		return "Turn on Secure Boot in the firmware (UEFI) settings. If a volume on this machine uses BitLocker, suspend BitLocker or have the recovery key at hand first, because changing this setting can make Windows ask for the key at the next start."
	}
	return "Turn on Secure Boot in the firmware settings. On Proxmox VE 8.1 and later the signed kernel supports it; check that every kernel module you rely on (for example ZFS, or out-of-tree drivers) is signed first."
}

// threatBrief lists recent KEV additions for products this environment runs
// that no finding already covers.
func (r *run) threatBrief() {
	k := r.in.Feeds.KEV
	if k == nil {
		return
	}
	covered := map[string]bool{}
	for _, f := range r.res.Findings {
		for _, c := range f.CVEs {
			covered[c] = true
		}
	}
	hasWin, hasLinux := false, false
	names := map[string]bool{}
	for _, s := range r.in.Snapshots {
		if _, ok := r.in.Charter.Host(s.Host); !ok {
			continue
		}
		switch s.Platform {
		case "windows":
			hasWin = true
			for _, p := range s.Rows("programs") {
				names[squash(p["name"])] = true
			}
		case "linux":
			hasLinux = true
			for _, p := range s.Rows("deb_packages") {
				names[squash(sourceName(p))] = true
			}
		}
	}
	cutoff := r.in.Now.AddDate(0, 0, -30).Format("2006-01-02")
	for _, e := range k.Vulnerabilities {
		if e.DateAdded < cutoff || covered[e.CVE] || !ValidNoteID(e.CVE) {
			continue
		}
		rel := (hasWin && strings.EqualFold(e.Vendor, "Microsoft") && strings.Contains(e.Product, "Windows")) ||
			(hasLinux && strings.EqualFold(e.Vendor, "Linux") && strings.EqualFold(e.Product, "Kernel")) ||
			names[squash(e.Product)]
		if rel {
			r.res.ThreatBrief = append(r.res.ThreatBrief, e)
		}
	}
	sort.Slice(r.res.ThreatBrief, func(i, j int) bool { return r.res.ThreatBrief[i].DateAdded > r.res.ThreatBrief[j].DateAdded })
}

func squash(s string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "", "_", "").Replace(s))
}

// sourceName returns the Debian source package name of a deb_packages row.
func sourceName(p map[string]string) string {
	src := strings.TrimSpace(p["source"])
	if src == "" {
		return p["name"]
	}
	if i := strings.IndexByte(src, ' '); i > 0 {
		return src[:i]
	}
	return src
}

// sourceVersion returns the version to compare against source-package
// advisories: the version in "source (version)" when present, otherwise the
// binary package version.
func sourceVersion(p map[string]string) string {
	src := strings.TrimSpace(p["source"])
	if i := strings.Index(src, " ("); i > 0 && strings.HasSuffix(src, ")") {
		return src[i+2 : len(src)-1]
	}
	return p["version"]
}

var _ = debver.Compare
var _ = feeds.KEVEntry{}
