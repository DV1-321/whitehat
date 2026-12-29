package investigate

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"whitehat/internal/llm"
)

// Lookup is one question an investigation may ask. The list below is all of
// them, compiled in: a model picks an id and gives an argument, and cannot
// add a lookup or change what one reads.
type Lookup struct {
	ID   string
	Arg  string // what the argument is, in words; empty when there is none
	Text string // what the lookup shows, for the model
	// valid is the pattern the argument must match; nil when there is none.
	valid *regexp.Regexp
	run   func(c *Case, arg string) string
	// about says which findings the lookup is offered for: "" every finding,
	// "listeners" findings about what a host offers on the network, "host"
	// findings about a computer, "phone" findings about a phone, "cluster"
	// findings about a Kubernetes cluster.
	about string
	// owners: the result holds the words of the owner and of whitehat, and no
	// row of the inventory. It is not searched for words planted by a host.
	owners bool
}

// notNetwork is the first part of the key of every kind of finding that has
// nothing to do with what a host listens for or lets in. A kind that is not
// named here (a check added later) is offered every lookup.
var notNetwork = map[string]bool{"encryption": true, "kernel": true, "packages": true, "pending": true, "lifecycle": true,
	"windows": true, "keys": true, "decoy": true, "banner": true, "autostart": true, "coverage": true, "collector": true, "android": true, "k8s": true}

// notPhone is the same for kinds of finding that are never about a phone.
var notPhone = map[string]bool{"encryption": true, "kernel": true, "packages": true, "pending": true, "lifecycle": true,
	"windows": true, "keys": true, "decoy": true, "banner": true, "autostart": true, "coverage": true, "collector": true,
	"exposure": true, "outside": true, "firewall": true, "tunnel": true, "events": true, "containers": true, "k8s": true}

// Offered returns the lookups a model may make about the finding with this
// key. A model is shown only these and may ask for no other: a finding about
// a drive is not answered from the list of listening ports, and a small model
// that is shown every lookup wanders off to one.
func Offered(key string) []Lookup {
	kind := strings.SplitN(key, "/", 2)[0]
	var out []Lookup
	for _, l := range Lookups {
		switch l.about {
		case "listeners":
			if notNetwork[kind] {
				continue
			}
		case "host":
			if kind == "android" || kind == "k8s" {
				continue
			}
		case "cluster":
			if kind != "k8s" {
				continue
			}
		case "phone":
			if notPhone[kind] {
				continue
			}
		}
		out = append(out, l)
	}
	return out
}

var (
	portRe = regexp.MustCompile(`^[0-9]{1,5}$`)
	// wordRe is a name or part of one: at least two plain characters, so a
	// search cannot be made to return every row.
	wordRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{1,39}$`)
)

const (
	maxRows = 12
	maxCell = 120
)

// Lookups is the whole list.
var Lookups = []Lookup{
	{ID: "port", about: "listeners", Arg: "a port number", Text: "which program listens on that port, on which address, and its file", valid: portRe,
		run: func(c *Case, arg string) string {
			return c.search([]string{"listening_ports"}, func(row map[string]string) bool { return row["port"] == arg })
		}},
	{ID: "port-history", about: "listeners", Arg: "a port number", Text: "in how many of the kept inventories that port was listening, since when, and by which programs", valid: portRe, run: portHistory},
	{ID: "usual-port", about: "listeners", Arg: "a port number", Text: "what normally uses that port (general knowledge, not from the host)", valid: portRe, run: usualPort},
	{ID: "expected-listeners", about: "listeners", owners: true, Text: "the listening ports the owner wrote down as expected on this host",
		run: func(c *Case, _ string) string {
			var out []string
			for _, l := range c.Charter.Listeners {
				if l.Host == c.Host {
					out = append(out, fmt.Sprintf("port=%d, protocol=%s, bind=%s, service=%s, why=%s", l.Port, l.Proto, l.Bind, llm.Clip(l.Service, maxCell), llm.Clip(l.Why, maxCell)))
				}
			}
			if len(out) == 0 {
				return "The owner's charter lists no expected listeners for " + c.Host + ".\n"
			}
			return "From the owner's charter:\n  " + strings.Join(out, "\n  ") + "\n"
		}},
	{ID: "owner-decisions", owners: true, Text: "what the owner decided earlier about findings on this host, in the owner's own words", run: ownerDecisions},
	{ID: "peer-decisions", owners: true, Text: "what other people the owner shares decisions with answered about this kind of finding on their own networks (theirs, not the owner's)", run: peerDecisions},
	{ID: "program-ports", about: "listeners", Arg: "part of a program's name", Text: "every port that program listens on", valid: wordRe,
		run: func(c *Case, arg string) string {
			return c.search([]string{"listening_ports"}, has(arg, "process", "process_path"))
		}},
	{ID: "service", about: "host", Arg: "part of a service's name", Text: "matching services: state, start type and the account each runs as", valid: wordRe,
		run: func(c *Case, arg string) string { return c.search([]string{"services"}, has(arg)) }},
	{ID: "new-service", about: "host", Arg: "part of a name", Text: "services installed in the last 30 days that match, with the program each runs", valid: wordRe,
		run: func(c *Case, arg string) string { return c.search([]string{"new_services"}, has(arg)) }},
	{ID: "installed", about: "host", Arg: "part of a program's or publisher's name", Text: "matching installed programs or packages: version, publisher, install date", valid: wordRe,
		run: func(c *Case, arg string) string {
			return c.search([]string{"programs", "deb_packages", "rpm_packages", "apps", "homebrew_packages"}, has(arg))
		}},
	{ID: "autostart", about: "host", Arg: "part of a name or folder", Text: "matching programs that start by themselves: startup entries, scheduled tasks, cron jobs", valid: wordRe,
		run: func(c *Case, arg string) string {
			return c.search([]string{"startup_items", "launch_items", "scheduled_tasks", "crontab"}, has(arg))
		}},
	{ID: "firewall-rule", about: "listeners", Arg: "a port number, or part of a rule's or program's name", Text: "enabled incoming firewall rules for that port or name", valid: regexp.MustCompile(portRe.String() + "|" + wordRe.String()),
		run: func(c *Case, arg string) string {
			if !portRe.MatchString(arg) {
				return c.search([]string{"firewall_rules"}, has(arg))
			}
			return c.search([]string{"firewall_rules"}, func(row map[string]string) bool {
				for _, p := range strings.Split(row["local_ports"], ",") {
					if strings.TrimSpace(p) == arg {
						return true
					}
				}
				return false
			})
		}},
	{ID: "security", about: "host", Text: "antivirus and firewall products, Windows Security Center's state, Secure Boot and disk encryption",
		run: func(c *Case, _ string) string {
			return c.search([]string{"security_products", "security_center", "secureboot", "bitlocker", "disk_encryption"}, nil)
		}},
	{ID: "accounts", about: "host", Text: "the local accounts and who is an administrator",
		run: func(c *Case, _ string) string { return c.search([]string{"users", "admins"}, nil) }},
	{ID: "phone-app", about: "phone", Arg: "part of an app's internal name", Text: "on a phone: matching apps, which store or program installed each, and whether each is a device administrator or may install other apps", valid: wordRe,
		run: func(c *Case, arg string) string {
			return c.search([]string{"packages", "system_packages", "device_admins", "install_sources"}, has(arg))
		}},
	{ID: "phone-app-history", about: "phone", Arg: "part of an app's internal name", Text: "on a phone: in how many of the kept inventories a matching app was installed, and since when", valid: wordRe, run: appHistory},
	{ID: "phone-rights", about: "phone", Text: "on a phone: which apps can read the screen (accessibility), read notifications, administer the device or install other apps",
		run: func(c *Case, _ string) string {
			return c.search([]string{"settings", "device_admins", "install_sources"}, func(row map[string]string) bool {
				n, isSetting := row["name"]
				return !isSetting || n == "secure/enabled_accessibility_services" || n == "secure/enabled_notification_listeners"
			})
		}},
	{ID: "phone-system", about: "phone", Text: "on a phone: Android version, security patch level, model, whether the bootloader is locked and the storage encrypted, the screen lock and the debugging settings",
		run: func(c *Case, _ string) string {
			return c.search([]string{"props", "device_state", "settings"}, func(row map[string]string) bool {
				return !strings.HasPrefix(row["name"], "secure/")
			})
		}},
	{ID: "cluster-workload", about: "cluster", Arg: "part of a pod's, workload's or namespace's name", Text: "in a cluster: matching pods and their containers: image, service account, and how each reaches into the machine", valid: wordRe,
		run: func(c *Case, arg string) string {
			return c.search([]string{"k8s_pods", "k8s_containers"}, has(arg, "namespace", "name", "pod", "workload"))
		}},
	{ID: "cluster-service", about: "cluster", Arg: "part of a service's or namespace's name", Text: "in a cluster: matching services, their type and ports", valid: wordRe,
		run: func(c *Case, arg string) string {
			return c.search([]string{"k8s_services"}, has(arg, "namespace", "name"))
		}},
	{ID: "cluster-admins", about: "cluster", Text: "in a cluster: every holder of the role cluster-admin, and the binding that gives it",
		run: func(c *Case, _ string) string {
			return c.search([]string{"k8s_bindings"}, func(row map[string]string) bool { return row["role"] == "cluster-admin" })
		}},
	{ID: "cluster-system", about: "cluster", Text: "in a cluster: the Kubernetes version, the nodes, the namespaces and the folders of the machine handed out as volumes",
		run: func(c *Case, _ string) string {
			return c.search([]string{"k8s_version", "k8s_nodes", "k8s_namespaces", "k8s_volumes"}, nil)
		}},
	{ID: "system", about: "host", Text: "the operating system, its version and how long the host has been up",
		run: func(c *Case, _ string) string { return c.search([]string{"os_version", "uptime"}, nil) }},
}

func lookupByID(id string) (Lookup, bool) {
	for _, l := range Lookups {
		if l.ID == id {
			return l, true
		}
	}
	return Lookup{}, false
}

// has returns a test for rows in which one of cols (any column when none is
// named) contains word, whatever the case.
func has(word string, cols ...string) func(map[string]string) bool {
	word = strings.ToLower(word)
	return func(row map[string]string) bool {
		if len(cols) == 0 {
			for _, v := range row {
				if strings.Contains(strings.ToLower(v), word) {
					return true
				}
			}
			return false
		}
		for _, col := range cols {
			if strings.Contains(strings.ToLower(row[col]), word) {
				return true
			}
		}
		return false
	}
}

// search renders the rows of the named tables that pass keep (every row when
// keep is nil). A table the inventory does not hold is left out unless none
// of them is there.
func (c *Case) search(tables []string, keep func(map[string]string) bool) string {
	if c.Snap == nil {
		return "No inventory of " + c.Host + " has been collected, so there is nothing to look up.\n"
	}
	var b strings.Builder
	found := 0
	for _, t := range tables {
		if !c.Snap.Has(t) {
			continue
		}
		found++
		var hit []map[string]string
		for _, row := range c.Snap.Rows(t) {
			if keep == nil || keep(row) {
				hit = append(hit, row)
			}
		}
		if len(hit) == 0 {
			fmt.Fprintf(&b, "%s: no matching rows.\n", t)
			continue
		}
		fmt.Fprintf(&b, "%s: %d matching:\n", t, len(hit))
		for i, row := range hit {
			if i == maxRows {
				fmt.Fprintf(&b, "  (%d more not shown)\n", len(hit)-maxRows)
				break
			}
			b.WriteString("  " + renderRow(row) + "\n")
		}
	}
	if found == 0 {
		return "The inventory of " + c.Host + " does not hold this (" + strings.Join(tables, ", ") + ").\n"
	}
	return b.String()
}

func renderRow(row map[string]string) string {
	var cells []string
	for _, k := range sortedKeys(row) {
		if v := strings.TrimSpace(row[k]); v != "" {
			cells = append(cells, k+"="+llm.Clip(v, maxCell))
		}
	}
	return strings.Join(cells, ", ")
}

func portHistory(c *Case, arg string) string {
	total, with := 0, 0
	first, last := "", ""
	procs := map[string]bool{}
	for _, s := range c.History {
		if !s.Has("listening_ports") {
			continue
		}
		total++
		hit := false
		for _, row := range s.Rows("listening_ports") {
			if row["port"] == arg {
				hit = true
				if p := strings.TrimSpace(row["process"]); p != "" {
					procs[llm.Clip(p, maxCell)] = true
				}
			}
		}
		if hit {
			with++
			at := s.CollectedAt.UTC().Format("2006-01-02")
			if first == "" {
				first = at
			}
			last = at
		}
	}
	switch {
	case total == 0:
		return "No kept inventory of " + c.Host + " lists listening ports.\n"
	case with == 0:
		return fmt.Sprintf("Port %s was listening in none of the %d kept inventories of %s.\n", arg, total, c.Host)
	}
	names := make([]string, 0, len(procs))
	for p := range procs {
		names = append(names, p)
	}
	sort.Strings(names)
	if len(names) > maxRows {
		names = names[:maxRows]
	}
	oldest := c.History[0].CollectedAt.UTC().Format("2006-01-02")
	return fmt.Sprintf("Port %s was listening in %d of the %d kept inventories of %s: first on %s, last on %s. The oldest kept inventory is from %s. Programs: %s.\n",
		arg, with, total, c.Host, first, last, oldest, strings.Join(names, ", "))
}

// usual is what commonly uses a port. It is general knowledge compiled in,
// not something a host reported, and it says nothing about what uses the
// port on this host.
var usual = map[int]string{
	21: "FTP file transfer", 22: "SSH remote login", 23: "Telnet (old, unencrypted remote login)", 25: "SMTP mail", 53: "DNS",
	80: "HTTP web server", 88: "Kerberos sign-in", 111: "RPC port mapper (Linux, NFS)", 123: "NTP time", 135: "Windows RPC endpoint mapper, part of Windows",
	137: "NetBIOS name service, part of Windows file sharing", 138: "NetBIOS datagrams, part of Windows file sharing", 139: "NetBIOS session, part of Windows file sharing",
	443: "HTTPS web server", 445: "SMB, Windows file and printer sharing", 500: "IKE, used by VPNs", 546: "DHCPv6 client", 631: "IPP printing (CUPS)",
	1900: "SSDP device discovery, part of Windows", 2049: "NFS file sharing", 3306: "MySQL or MariaDB database", 3389: "Remote Desktop", 4500: "IPsec NAT traversal, used by VPNs",
	5040: "Windows Connected Devices Platform service, part of Windows", 5050: "Windows Connected Devices Platform service, part of Windows", 5353: "mDNS name discovery, used by Windows, browsers and Apple software",
	5355: "LLMNR name resolution, part of Windows", 5357: "Web Services for Devices (network discovery), part of Windows", 5432: "PostgreSQL database", 5900: "VNC remote screen",
	5985: "Windows Remote Management (PowerShell remoting) over HTTP", 5986: "Windows Remote Management (PowerShell remoting) over HTTPS",
	7680: "Windows Delivery Optimization, which shares Windows Update downloads between PCs", 8006: "Proxmox web interface", 8080: "a web server or proxy on an alternative port",
	11434: "Ollama, a local AI model server", 41641: "Tailscale",
}

func usualPort(_ *Case, arg string) string {
	n, _ := strconv.Atoi(arg)
	const caveat = " This is general knowledge and not from the host: any program can open any port, so check which program has it.\n"
	switch what, ok := usual[n]; {
	case ok:
		return fmt.Sprintf("Port %d is normally %s.", n, what) + caveat
	case n >= 49152 && n <= 65535:
		return fmt.Sprintf("Port %d is in the range from which the system hands out ports at random; on Windows, system services (RPC) get such ports anew at each start.", n) + caveat
	}
	return fmt.Sprintf("whitehat knows no usual use of port %d.", n) + caveat
}

// appHistory says in how many kept inventories of a phone an app whose name
// contains arg was installed.
func appHistory(c *Case, arg string) string {
	word := strings.ToLower(arg)
	total := 0
	type seen struct {
		n           int
		first, last string
		in          int // the last inventory it was counted in
	}
	apps := map[string]*seen{}
	for _, s := range c.History {
		if !s.Has("packages") {
			continue
		}
		total++
		at := s.CollectedAt.UTC().Format("2006-01-02")
		// Counted once for each inventory, however many were taken that day.
		for _, row := range s.Rows("packages") {
			name := llm.Clip(row["name"], maxCell)
			if !strings.Contains(strings.ToLower(name), word) {
				continue
			}
			a := apps[name]
			if a == nil {
				a = &seen{first: at}
				apps[name] = a
			}
			if a.in != total {
				a.n++
			}
			a.in, a.last = total, at
		}
	}
	switch {
	case total == 0:
		return "No kept inventory of " + c.Host + " lists apps.\n"
	case len(apps) == 0:
		return fmt.Sprintf("No app with %q in its name was installed in any of the %d kept inventories of %s.\n", arg, total, c.Host)
	}
	names := make([]string, 0, len(apps))
	for n := range apps {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	fmt.Fprintf(&b, "%d kept inventories of %s list apps; the oldest is from %s.\n", total, c.Host, c.History[0].CollectedAt.UTC().Format("2006-01-02"))
	for i, n := range names {
		if i == maxRows {
			fmt.Fprintf(&b, "  (%d more not shown)\n", len(names)-maxRows)
			break
		}
		a := apps[n]
		fmt.Fprintf(&b, "  %s: installed in %d of them, first on %s, last on %s\n", n, a.n, a.first, a.last)
	}
	return b.String()
}

// Ask makes one lookup for this case, by the same rules as for a model: the
// lookup must be one offered for the finding, and its argument must fit.
func (c *Case) Ask(id, arg string) (string, error) {
	id, arg = strings.ToLower(strings.TrimSpace(id)), strings.TrimSpace(arg)
	for _, l := range Offered(c.Finding.Key) {
		if l.ID != id {
			continue
		}
		if l.valid == nil {
			return l.run(c, ""), nil
		}
		if !l.valid.MatchString(arg) {
			return "", fmt.Errorf("the lookup %s needs %s, in plain letters and digits", id, l.Arg)
		}
		return l.run(c, arg), nil
	}
	return "", fmt.Errorf("there is no lookup %q for this finding", id)
}
