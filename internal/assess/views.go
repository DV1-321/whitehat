package assess

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
)

// HostView is the environment model for one host: what the agent knows about
// it, written to model/<host>.md after every assessment.
type HostView struct {
	Name, Role, OS, Criticality string
	Collected                   time.Time
	SnapshotFile, SnapshotSHA   string
	OsqueryVersion              string
	OSName, OSVersion           string
	Kernel, KernelArgs, Arch    string
	WindowsBuild, Product       string
	ProxmoxVersion              string
	UptimeDays                  float64
	SecureBoot                  string
	Listeners                   []ListenerView
	Outside                     []string // what the newest network scan saw, one line per address
	Tunnels                     []string
	Packages                    int
	VulnFixable, VulnUnfixed    int
	VulnKEV, VulnLow            int
	Pending, PendingSecurity    int
	AptListsAge                 string
	Admins                      []string
	Encryption                  []string
	KernelGuard                 []string
	SecurityCenter              []string
	Antivirus                   []string // which antivirus guards it, one line each
	Containers                  []string
	Accounts, Modules           int
	Notes                       []string
}

// ListenerView is one network listener that is reachable from off the host.
type ListenerView struct {
	Port     int
	Proto    string
	Address  string
	Scope    string // any, lan, tailnet, public
	Process  string
	Path     string
	Expected bool
	Risk     string
}

// CVENote collects everything known about one CVE, for knowledge/<CVE>.md.
type CVENote struct {
	CVE      string
	KEV      *feeds.KEVEntry
	EPSS     *feeds.EPSSScore
	SSVC     *feeds.SSVCEntry
	MSRC     []MSRCRef
	OSV      []OSVRef
	Hosts    []string
	Findings []string
}

// MSRCRef is a CVE's appearance in a Microsoft monthly release.
type MSRCRef struct {
	Month, Title, Severity, KB string
	Exploited                  bool
}

// OSVRef is a CVE's appearance in a distribution's advisory (OSV for Debian,
// Ubuntu's own notices).
type OSVRef struct {
	ID, Summary, Ecosystem, Package, Fixed, Urgency string
	Feed                                            string // the threat data it is from: osv/Debian, usn/noble
}

// noteIDRe is the shape of an identifier that may get a knowledge note. The
// note's file name is the identifier, so anything else (a path, for example)
// coming from a feed is kept out of the Notes map and never becomes a file.
var noteIDRe = regexp.MustCompile(`^(CVE-\d{4}-\d{4,9}|ADV\d{6,9})$`)

// ValidNoteID reports whether id may name a knowledge note.
func ValidNoteID(id string) bool { return noteIDRe.MatchString(id) }

func (r *run) note(cve string) *CVENote {
	if !ValidNoteID(cve) {
		return &CVENote{CVE: cve} // used by the caller, never stored or written
	}
	n, ok := r.res.Notes[cve]
	if !ok {
		n = &CVENote{CVE: cve}
		if e, ok := r.in.Feeds.KEV.Get(cve); ok {
			n.KEV = e
		}
		if s, ok := r.in.Feeds.EPSS.Get(cve); ok {
			sc := s
			n.EPSS = &sc
		}
		if e, ok := r.in.Feeds.SSVC.Get(cve); ok {
			n.SSVC = &e
		}
		r.res.Notes[cve] = n
	}
	return n
}

func (n *CVENote) addHost(h string) {
	for _, x := range n.Hosts {
		if x == h {
			return
		}
	}
	n.Hosts = append(n.Hosts, h)
	sort.Strings(n.Hosts)
}

func (r *run) hostView(h charter.Host, s *snapshot.Snapshot) *HostView {
	v := &HostView{Name: h.Name, Role: h.Role, OS: h.OS, Criticality: h.Criticality}
	if s == nil {
		return v
	}
	v.Collected = s.CollectedAt
	v.SnapshotFile = s.File
	v.SnapshotSHA = s.SHA256
	v.OsqueryVersion = s.Osquery.Version
	osv := s.First("os_version")
	v.OSName = osv["name"]
	v.OSVersion = osv["version"]
	v.Arch = osv["arch"]
	k := s.First("kernel_info")
	v.Kernel = k["version"]
	v.KernelArgs = k["arguments"]
	if up, err := strconv.ParseFloat(s.First("uptime")["total_seconds"], 64); err == nil {
		v.UptimeDays = up / 86400
	}
	v.Accounts = len(s.Rows("users"))
	v.Modules = len(s.Rows("kernel_modules"))
	for _, a := range s.Rows("admins") {
		v.Admins = append(v.Admins, a["username"])
	}
	sort.Strings(v.Admins)
	v.Admins = uniq(v.Admins)
	for _, p := range s.Rows("deb_packages") {
		if debInstalled(p["status"]) {
			v.Packages++
		}
		if p["name"] == "pve-manager" {
			v.ProxmoxVersion = p["version"]
		}
	}
	if n := len(s.Rows("programs")); n > 0 {
		v.Packages = n
	}
	for _, c := range s.Rows("docker_containers") {
		v.Containers = append(v.Containers, c["name"]+" ("+c["image"]+", "+c["state"]+")")
	}
	v.Tunnels = detectTunnels(s)
	return v
}

// detectTunnels names the tunnel software found on a host, so the owner can
// add it to the charter's crown jewels.
func detectTunnels(s *snapshot.Snapshot) []string {
	found := map[string]string{}
	for _, row := range s.Rows("services") {
		id := strings.ToLower(row["id"] + " " + row["name"] + " " + row["display_name"])
		state := row["active_state"] + row["status"]
		switch {
		case strings.Contains(id, "tailscale"):
			found["Tailscale"] = state
		case strings.Contains(id, "wg-quick@") || strings.Contains(id, "wireguardtunnel") || strings.Contains(id, "wireguard"):
			found["WireGuard"] = state
		case strings.Contains(id, "openvpn"):
			found["OpenVPN"] = state
		case strings.Contains(id, "cloudflared"):
			found["Cloudflare Tunnel"] = state
		}
	}
	for _, row := range s.Rows("interface_addresses") {
		i := strings.ToLower(row["interface"] + " " + row["friendly_name"])
		switch {
		case strings.Contains(i, "tailscale"):
			if _, ok := found["Tailscale"]; !ok {
				found["Tailscale"] = "interface present"
			}
		case strings.HasPrefix(i, "wg"):
			if _, ok := found["WireGuard"]; !ok {
				found["WireGuard"] = "interface present"
			}
		}
	}
	var out []string
	for k, st := range found {
		if st == "" {
			out = append(out, k)
		} else {
			out = append(out, k+" ("+strings.ToLower(st)+")")
		}
	}
	sort.Strings(out)
	return out
}
