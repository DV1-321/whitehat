package drift

import (
	"net"
	"regexp"
	"sort"
	"strings"

	"whitehat/internal/snapshot"
)

// Windows changes some names and addresses by itself, and a comparison that
// takes them word for word reports the same thing as new again and again:
//   - a Hyper-V or WSL adapter (vEthernet) gets a new private address at each
//     start, and the link-local IPv6 address of an adapter is made up anew;
//     the adapter's name stays;
//   - a Store app's firewall rule and folder carry the package's version
//     (Microsoft.SecHealthUI_1000.29700.1004.0_x64__8wekyb3d8bbwe), and so do
//     the folders of programs that keep each version apart (OneDrive,
//     EdgeWebView: ...\158.0.4370.61\msedgewebview2.exe);
//   - Windows' SoftLanding tasks get a new {GUID} in their name each time
//     they are made again.
// The stable forms here give each of those one form, for matching only. What
// is shown is always the value as it was read.
//
// A stable form must not let a different program pass for a known one, so
// each is narrow:
//   - a version in a Store name or folder is left out only when it is the
//     version the same snapshot lists as installed for that package;
//   - a folder named by a version is left out only under Program Files, which
//     only an administrator can write, or when the folder above it names an
//     installed program that has exactly that version. In a user's own
//     folders anyone signed in can make a sibling folder "9.9.9", so there the
//     version must be one the snapshot says is installed;
//   - a {GUID} is left out only under \SoftLanding\;
//   - the file name, and a folder named like an IPv4 address (a share on
//     another computer), are always kept;
//   - an adapter's address gives way to its name, but its kind of address
//     (private, Tailscale, public ...) is kept, so a renamed adapter that now
//     faces another network still differs.

// norm is what one snapshot says about itself that the stable forms need.
type norm struct {
	adapters map[string]string   // address -> the adapter's name
	programs map[string][]string // lower-case program name -> its versions
}

func newNorm(s *snapshot.Snapshot) *norm {
	n := &norm{adapters: InterfaceNames(s), programs: map[string][]string{}}
	if s == nil {
		return n
	}
	for _, row := range s.Rows("programs") {
		name := strings.ToLower(strings.TrimSpace(row["name"]))
		if v := strings.TrimSpace(row["version"]); name != "" && v != "" {
			n.programs[name] = append(n.programs[name], v)
		}
	}
	return n
}

// installed reports whether the snapshot lists the program (by its exact
// name, case aside) at that version.
func (n *norm) installed(name, version string) bool {
	return contains(n.programs[strings.ToLower(name)], version)
}

// installedLike reports whether a program named like the folder (case aside)
// is installed at exactly that version: the folder above a version folder
// usually names the product ("OneDrive" above 26.213.1101.0009 for "Microsoft
// OneDrive"; "AnthropicClaude" above app-19.9903.0 for "Claude"). Since the
// version must be the installed one, the folder this lets pass is in
// practice the one the program's own installer made.
func (n *norm) installedLike(folder, version string) bool {
	folder = strings.ToLower(folder)
	if len(folder) < 4 {
		return false
	}
	for name, vs := range n.programs {
		if len(name) >= 4 && (strings.Contains(name, folder) || strings.Contains(folder, name)) && contains(vs, version) {
			return true
		}
	}
	return false
}

// storeName is a Store package's full name at the start of a text:
// Name_Version_Architecture_ResourceId_PublisherId.
var storeName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9.\-]*)_(\d+\.\d+\.\d+\.\d+)_(x64|x86|arm64|arm|neutral)_`)

// wholeVersion is a folder named only by a version (2 to 4 numbers).
var wholeVersion = regexp.MustCompile(`^\d+(\.\d+){1,3}$`)

// versionSuffix is a version of 3 or 4 numbers at the end of a folder's
// name, after a dash or an underscore (jdk-17.0.21).
var versionSuffix = regexp.MustCompile(`([-_])\d+(\.\d+){2,3}$`)

// softLandingGUID is the {GUID} at the end of a SoftLanding task's name.
var softLandingGUID = regexp.MustCompile(`-\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)

// store gives a text that starts with a Store package's full name a form
// without the version, when the snapshot lists that version as installed.
func (n *norm) store(s string) string {
	m := storeName.FindStringSubmatchIndex(s)
	if m == nil || !n.installed(s[m[2]:m[3]], s[m[4]:m[5]]) {
		return s
	}
	return s[:m[4]] + "*" + s[m[5]:]
}

// name is a firewall rule's name in its stable form. Windows names a Store
// app's rule @{<package full name>?ms-resource://...}.
func (n *norm) name(s string) string {
	if strings.HasPrefix(s, "@{") {
		return "@{" + n.store(s[2:])
	}
	return s
}

// adminOnly reports whether a lower-case Windows path is in a folder only an
// administrator can write.
func adminOnly(p string) bool {
	for _, root := range []string{`c:\program files\`, `c:\program files (x86)\`, `%programfiles%\`, `%programfiles(x86)%\`, `%programw6432%\`} {
		if strings.HasPrefix(p, root) {
			return true
		}
	}
	return false
}

// windowsPath reports whether a path is written the Windows way.
func windowsPath(p string) bool {
	return strings.ContainsRune(p, '\\') || len(p) > 1 && p[1] == ':' || strings.HasPrefix(p, "%")
}

// path is a program path in its stable form. Windows paths are compared
// without regard to case, as Windows does.
func (n *norm) path(s string) string {
	if !windowsPath(s) {
		return s
	}
	s = strings.ToLower(strings.ReplaceAll(s, "/", `\`))
	admin := adminOnly(s)
	parts := strings.Split(s, `\`)
	// The last part is the file name and is kept as it is.
	for i := 0; i < len(parts)-1; i++ {
		p := parts[i]
		switch {
		case p == "" || net.ParseIP(p).To4() != nil:
		case storeName.MatchString(p):
			if admin {
				parts[i] = storeName.ReplaceAllString(p, "${1}_*_${3}_")
			} else {
				parts[i] = n.store(p)
			}
		case wholeVersion.MatchString(p):
			if admin || i > 0 && n.installedLike(parts[i-1], p) {
				parts[i] = "*"
			}
		case versionSuffix.MatchString(p):
			m := versionSuffix.FindStringIndex(p)
			if admin || i > 0 && n.installedLike(parts[i-1], p[m[0]+1:]) || n.installedLike(p[:m[0]], p[m[0]+1:]) {
				parts[i] = versionSuffix.ReplaceAllString(p, "${1}*")
			}
		}
	}
	return strings.Join(parts, `\`)
}

// taskPath is a scheduled task's path in its stable form: a SoftLanding
// task without its {GUID}.
func taskPath(s string) string {
	if !strings.HasPrefix(strings.ToLower(s), `\softlanding\`) {
		return s
	}
	return softLandingGUID.ReplaceAllString(s, "-{*}")
}

// canonAddr is an address in one form: no zone, lower case.
func canonAddr(a string) string {
	a = strings.TrimSpace(a)
	if i := strings.IndexByte(a, '%'); i >= 0 {
		a = a[:i]
	}
	if ip := net.ParseIP(a); ip != nil {
		return ip.String()
	}
	return strings.ToLower(a)
}

// InterfaceNames maps each address of the snapshot's own network adapters to
// the adapter's name (its friendly name on Windows, its interface name
// elsewhere). An address on more than one adapter (a link-local address can
// be) maps to their names together, in a fixed order.
func InterfaceNames(s *snapshot.Snapshot) map[string]string {
	all := map[string][]string{}
	if s != nil {
		for _, row := range s.Rows("interface_addresses") {
			name := strings.TrimSpace(row["friendly_name"])
			if name == "" {
				name = strings.TrimSpace(row["interface"])
			}
			if a := canonAddr(row["address"]); a != "" && name != "" && !contains(all[a], name) {
				all[a] = append(all[a], name)
			}
		}
	}
	out := make(map[string]string, len(all))
	for a, names := range all {
		sort.Strings(names)
		out[a] = strings.Join(names, " + ")
	}
	return out
}

// addrKind names the kind of network an address belongs to.
func addrKind(ip net.IP) string {
	v4 := ip.To4()
	switch {
	case ip.IsLoopback():
		return "loopback"
	case ip.IsLinkLocalUnicast():
		return "link-local"
	case v4 != nil && v4[0] == 10:
		return "private 10/8"
	case v4 != nil && v4[0] == 172 && v4[1]&0xf0 == 16:
		return "private 172.16/12"
	case v4 != nil && v4[0] == 192 && v4[1] == 168:
		return "private 192.168/16"
	case v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64:
		return "shared 100.64/10"
	case ip.IsPrivate():
		return "private"
	}
	return "public"
}

// listenPlace says where a port listens, for matching: an address on every
// adapter as it is (0.0.0.0 and :: stay apart), an address of one of the
// computer's own adapters as that adapter's name and the kind of address,
// and any other address as it is.
func listenPlace(addr string, names map[string]string) string {
	a := canonAddr(addr)
	ip := net.ParseIP(a)
	if ip == nil || ip.IsUnspecified() {
		return a
	}
	if n := names[a]; n != "" {
		return "adapter " + n + " (" + addrKind(ip) + ")"
	}
	return a
}
