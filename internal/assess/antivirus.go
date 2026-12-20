package assess

import (
	"sort"
	"strconv"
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
		// One line per product, with its packages: ClamAV and its daemon are
		// one antivirus. A package removed with its settings kept is not there.
		pkgs := map[string][]string{}
		for _, t := range []string{"deb_packages", "rpm_packages"} {
			for _, p := range s.Rows(t) {
				if t == "deb_packages" && !debInstalled(p["status"]) {
					continue
				}
				if pr, ok := antivirus.FindPackage(p["name"]); ok && !containsStr(pkgs[pr.Name], p["name"]) {
					pkgs[pr.Name] = append(pkgs[pr.Name], p["name"])
				}
			}
		}
		for name, ps := range pkgs {
			sort.Strings(ps)
			word := "package "
			if len(ps) > 1 {
				word = "packages "
			}
			found[name+" ("+word+strings.Join(ps, ", ")+")"] = true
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

// AntivirusTally is what one antivirus product's lines in the Windows event
// log add up to: detections, items it removed, items it could not, and times
// its protection was turned off, with the dates.
type AntivirusTally struct {
	Product                     antivirus.Product
	Found, Removed, Failed, Off int
	First, Last, OffLast        string
	// FailFirst and FailLast are the days of the items it could not clean
	// or remove.
	FailFirst, FailLast string
}

// AntivirusTallies adds up, for each product, rows of the events_antivirus
// query (or its live twin). A product that writes one event to two logs
// (Mirrored) counts the busiest of them; the logs of any other product are
// added up. The live watch uses the same reading.
func AntivirusTallies(rows []map[string]string) []AntivirusTally {
	type logKey struct{ product, channel, source string }
	per := map[logKey]*AntivirusTally{}
	for _, row := range rows {
		p, l, ok := antivirus.FindLog(row["channel"], row["source"])
		if !ok {
			continue
		}
		id, _ := strconv.Atoi(row["eventid"])
		n, _ := strconv.Atoi(row["n"])
		k := logKey{p.Name, l.Channel, l.Source}
		t := per[k]
		if t == nil {
			t = &AntivirusTally{Product: p}
			per[k] = t
		}
		switch l.Kind(id) {
		case "found":
			t.Found += n
			if f := day(row["first"]); t.First == "" || f < t.First {
				t.First = f
			}
			if last := day(row["last"]); last > t.Last {
				t.Last = last
			}
		case "removed":
			t.Removed += n
		case "failed":
			t.Failed += n
			if f := day(row["first"]); t.FailFirst == "" || f < t.FailFirst {
				t.FailFirst = f
			}
			if last := day(row["last"]); last > t.FailLast {
				t.FailLast = last
			}
		case "off":
			t.Off += n
			if last := day(row["last"]); last > t.OffLast {
				t.OffLast = last
			}
		}
	}
	keys := make([]logKey, 0, len(per))
	for k := range per {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.product != b.product {
			return a.product < b.product
		}
		if a.channel != b.channel {
			return a.channel < b.channel
		}
		return a.source < b.source
	})
	var out []AntivirusTally
	for _, k := range keys {
		t := per[k]
		size := func(t AntivirusTally) int { return t.Found + t.Removed + t.Failed + t.Off }
		switch last := len(out) - 1; {
		case last < 0 || out[last].Product.Name != k.product:
			out = append(out, *t)
		case !t.Product.Mirrored:
			out[last] = addTally(out[last], *t)
		case size(*t) > size(out[last]):
			out[last] = *t
		}
	}
	return out
}

// addTally adds two logs' tallies of one product, keeping the widest dates.
func addTally(a, b AntivirusTally) AntivirusTally {
	a.Found, a.Removed, a.Failed, a.Off = a.Found+b.Found, a.Removed+b.Removed, a.Failed+b.Failed, a.Off+b.Off
	early := func(x, y string) string {
		if x == "" || (y != "" && y < x) {
			return y
		}
		return x
	}
	late := func(x, y string) string {
		if y > x {
			return y
		}
		return x
	}
	a.First, a.Last, a.OffLast = early(a.First, b.First), late(a.Last, b.Last), late(a.OffLast, b.OffLast)
	a.FailFirst, a.FailLast = early(a.FailFirst, b.FailFirst), late(a.FailLast, b.FailLast)
	return a
}

// keyWord makes a product name fit a finding's key: lower case, a dash for
// each space.
func keyWord(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), " ", "-")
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
