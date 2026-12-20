package assess

import (
	"sort"
	"strings"

	"whitehat/internal/antivirus"
	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// onAntivirus returns the names of the antivirus products Windows Security
// reports on, as the inventory holds them.
func onAntivirus(s *snapshot.Snapshot) []string {
	var on []string
	for _, p := range s.Rows("security_products") {
		if strings.EqualFold(p["type"], "Antivirus") && strings.EqualFold(p["state"], "On") {
			on = append(on, p["name"])
		}
	}
	return on
}

// isDefender says whether a name from Windows Security is Microsoft's own
// antivirus.
func isDefender(name string) bool {
	p, ok := antivirus.Find(name)
	return ok && p.Defender
}

// otherAntivirus returns the name of an antivirus other than Microsoft
// Defender that is registered with Windows Security: one that is on before
// one that is not, or "".
func otherAntivirus(s *snapshot.Snapshot) string {
	var off string
	for _, p := range s.Rows("security_products") {
		if !strings.EqualFold(p["type"], "Antivirus") || isDefender(p["name"]) {
			continue
		}
		if strings.EqualFold(p["state"], "On") {
			return p["name"]
		}
		if off == "" {
			off = p["name"]
		}
	}
	return off
}

// othersOn returns the antivirus products other than Microsoft Defender that
// Windows Security reports on, each once.
func othersOn(s *snapshot.Snapshot) []string {
	var out []string
	for _, n := range onAntivirus(s) {
		if !isDefender(n) && !containsStr(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// antivirusInUse says which antivirus guards a host: on Windows the products
// Windows Security knows and whether each is on; on a Mac XProtect and the
// antivirus applications installed; on Linux the antivirus packages
// installed. It raises nothing by itself: an antivirus that is off is the
// Security Center check's (windowsProtection), and a Linux computer without
// one is usual.
func (r *run) antivirusInUse(h charter.Host, s *snapshot.Snapshot, v *HostView) {
	const name = "antivirus"
	switch s.Platform {
	case "windows":
		if !s.Has("security_products") {
			return
		}
		var lines, on []string
		others := othersOn(s)
		seen := map[string]bool{}
		for _, p := range s.Rows("security_products") {
			if !strings.EqualFold(p["type"], "Antivirus") || seen[p["name"]] {
				continue
			}
			seen[p["name"]] = true
			state := strings.ToLower(p["state"])
			line := p["name"] + ": " + orUnknown(state)
			switch {
			case state == "on" && p["signatures_up_to_date"] == "1":
				line += ", signatures up to date"
				on = append(on, p["name"])
			case state == "on":
				line += ", signatures out of date"
				on = append(on, p["name"])
			case isDefender(p["name"]) && len(others) > 0:
				line += " (Windows switches it off while " + strings.Join(others, " and ") + " is on)"
			}
			lines = append(lines, line)
		}
		if len(lines) == 0 {
			r.check(h.Name, name, "skip", "Windows Security lists no antivirus")
			return
		}
		v.Antivirus = append(v.Antivirus, lines...)
		if len(on) == 0 {
			r.check(h.Name, name, "fail", "Windows Security reports no antivirus on: "+strings.Join(lines, "; "))
			return
		}
		note := strings.Join(lines, "; ")
		if ok, why := antivirus.TestFileTests(on); !ok {
			note += ". The weekly alarm test leaves no test file here, because " + why
		}
		r.check(h.Name, name, "pass", note)
	case "darwin":
		found := map[string]bool{}
		for _, a := range s.Rows("apps") {
			if p, ok := antivirus.FindBundle(a["bundle_identifier"]); ok {
				found[p.Name] = true
			}
		}
		line := "XProtect, built into macOS, checks programs as they are opened"
		if names := keysSorted(found); len(names) > 0 {
			line += "; antivirus installed: " + strings.Join(names, ", ")
		}
		v.Antivirus = append(v.Antivirus, line)
		r.check(h.Name, name, "pass", line)
	case "linux":
		found := map[string]bool{}
		for _, t := range []string{"deb_packages", "rpm_packages"} {
			for _, p := range s.Rows(t) {
				if pr, ok := antivirus.FindPackage(p["name"]); ok {
					found[pr.Name+" (package "+p["name"]+")"] = true
				}
			}
		}
		if names := keysSorted(found); len(names) > 0 {
			line := "antivirus installed: " + strings.Join(names, ", ")
			v.Antivirus = append(v.Antivirus, line)
			r.check(h.Name, name, "pass", line)
			return
		}
		if s.Has("deb_packages") || s.Has("rpm_packages") {
			r.check(h.Name, name, "skip", "no antivirus package is installed; most Linux computers run without one, and whitehat does not ask for one")
		}
	}
}

func keysSorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
