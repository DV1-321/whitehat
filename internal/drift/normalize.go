package drift

import (
	"net"
	"regexp"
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
//   - some of Windows' own scheduled tasks get a new {GUID} in their name
//     each time they are made again.
// The functions here give each of those one stable form, for matching only.
// What is shown is always the value as it was read.

// storeVersion is the version inside a Store package's full name:
// Name_Version_Architecture_ResourceId_PublisherId.
var storeVersion = regexp.MustCompile(`_\d+\.\d+\.\d+\.\d+_(x64|x86|arm64|arm|neutral)_`)

// wholeVersion is a folder named only by a version (2 to 4 numbers).
var wholeVersion = regexp.MustCompile(`^\d+(\.\d+){1,3}$`)

// versionSuffix is a version of 3 or 4 numbers at the end of a folder's
// name, after a dash or an underscore (lmlink-connector-...-avx2-0.2.3).
var versionSuffix = regexp.MustCompile(`([-_])\d+(\.\d+){2,3}$`)

// taskGUID is a {GUID} in a scheduled task's path.
var taskGUID = regexp.MustCompile(`\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}`)

// StableName is a Store app's firewall rule name without the package version.
func StableName(s string) string {
	return storeVersion.ReplaceAllString(s, "_*_${1}_")
}

// StablePath is a program path with the versions in its folder names left
// out: a Store package folder, a folder named by a version, and a version at
// the end of a folder's name. The file name itself is kept, and so is a
// folder named like an IPv4 address (a share on another computer), so that a
// program moved to another place still differs.
func StablePath(s string) string {
	s = StableName(s)
	var b strings.Builder
	start := 0
	// The separators are single bytes that never occur inside a UTF-8
	// sequence, so the path can be walked byte by byte.
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' && s[i] != '/' {
			continue
		}
		b.WriteString(stableFolder(s[start:i])) // a separator follows: a folder
		b.WriteByte(s[i])
		start = i + 1
	}
	b.WriteString(s[start:]) // the file name, kept as it is
	return b.String()
}

func stableFolder(p string) string {
	if p == "" || net.ParseIP(p).To4() != nil {
		return p
	}
	if wholeVersion.MatchString(p) {
		return "*"
	}
	return versionSuffix.ReplaceAllString(p, "${1}*")
}

// StableTaskPath is a scheduled task's path with each {GUID} left out.
func StableTaskPath(s string) string {
	return taskGUID.ReplaceAllString(s, "{*}")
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
// elsewhere).
func InterfaceNames(s *snapshot.Snapshot) map[string]string {
	out := map[string]string{}
	if s == nil {
		return out
	}
	for _, row := range s.Rows("interface_addresses") {
		name := strings.TrimSpace(row["friendly_name"])
		if name == "" {
			name = strings.TrimSpace(row["interface"])
		}
		if a := canonAddr(row["address"]); a != "" && name != "" {
			out[a] = name
		}
	}
	return out
}

// listenPlace says where a port listens, for matching: an address on every
// adapter as it is (0.0.0.0 and :: stay apart), an address of one of the
// computer's own adapters as that adapter's name, and any other address as it
// is.
func listenPlace(addr string, names map[string]string) string {
	a := canonAddr(addr)
	if ip := net.ParseIP(a); ip != nil && ip.IsUnspecified() {
		return a
	}
	if n := names[a]; n != "" {
		return "adapter " + n
	}
	return a
}
