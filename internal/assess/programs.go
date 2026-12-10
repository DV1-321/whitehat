package assess

import (
	"fmt"
	"sort"
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
)

// installedPrograms compares the programs installed on a Windows host with
// the public CVE records (internal/feeds, products.go): is the 7-Zip, the
// browser or the Java here a version that a record names as affected?
//
// Only programs whitehat knows by name are compared, because guessing which
// record means which program would raise findings about the wrong one. The
// check says how many it compared, and the report says what it does not
// cover. Matching happens here, on this machine; the list of programs is
// never sent anywhere.
func (r *run) installedPrograms(h charter.Host, s *snapshot.Snapshot) {
	const name = "installed programs"
	if !s.Has("programs") {
		return
	}
	type inst struct {
		p feeds.Product
		v string
	}
	seen := map[string]bool{}
	var found []inst
	for _, row := range s.Rows("programs") {
		p, v, ok := feeds.InstalledProduct(row["name"], row["version"])
		if !ok || seen[p.ID+" "+v] {
			continue
		}
		seen[p.ID+" "+v] = true
		found = append(found, inst{p, v})
	}
	r.cover("Installed programs are compared with the public CVE records only for the programs whitehat knows by name (" + catalogNames() +
		"). Other programs are not compared, and neither is Microsoft Office: Microsoft's records give no version to compare with. Keep those up to date with their own updaters.")
	if len(found) == 0 {
		return
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].p.Name != found[j].p.Name {
			return found[i].p.Name < found[j].p.Name
		}
		return found[i].v < found[j].v
	})
	var all []string
	for _, f := range found {
		all = append(all, f.p.Name+" "+f.v)
	}
	if r.in.Feeds.Products == nil {
		r.check(h.Name, name, "skip", "the public CVE records are not downloaded")
		r.cover(fmt.Sprintf("%s on %s %s not compared with the public CVE records, because they are not downloaded (%s): run `whitehat feeds update`.", plural(len(found), "program", "programs"), h.Name, map[bool]string{true: "was", false: "were"}[len(found) == 1], listLimit(all, 6)))
		return
	}

	type hit struct {
		inst
		cves, kev   []string
		fixed, sev  string
		note, title string
		// other is the highest fixed version named only for a newer line of
		// releases, and others how many records name only such a one.
		other  string
		others int
	}
	var hits []hit
	var cves, kev []string
	ev := []string{r.snapEv(s, "programs")}
	for _, f := range found {
		x := hit{inst: f}
		for _, c := range r.in.Feeds.Products.For(f.p.ID) {
			ok, fixed := c.Affects(f.v, f.p.Java)
			if !ok {
				continue
			}
			x.cves = append(x.cves, c.CVE)
			x.sev = maxSev(x.sev, c.Severity)
			// The version to update to is the highest one the records name for
			// the installed line of releases (3.12.x for 3.12.10). A record that
			// names only a newer line as fixed is counted apart: "update to
			// 3.16" would be wrong advice for someone on 3.12.
			switch {
			case f.p.Java:
				// For Java the record names the last affected release.
				if last := strings.TrimPrefix(fixed, "a release later than "); x.fixed == "" || feeds.CompareVersions(last, x.fixed) > 0 {
					x.fixed = last
				}
			case fixed == "":
			case feeds.SameLine(f.v, fixed):
				if x.fixed == "" || feeds.CompareVersions(fixed, x.fixed) > 0 {
					x.fixed = fixed
				}
			default:
				x.others++
				if x.other == "" || feeds.CompareVersions(fixed, x.other) > 0 {
					x.other = fixed
				}
			}
			if _, ok := r.in.Feeds.KEV.Get(c.CVE); ok {
				x.kev = append(x.kev, c.CVE)
			}
			if x.title == "" || newerCVE(c.CVE, x.note) {
				x.note, x.title = c.CVE, c.Title
			}
		}
		if len(x.cves) == 0 {
			continue
		}
		// The newest records first. The finding names at most 25 for each
		// program, those used in attacks before the others: an old browser can
		// match thousands, and the count says how many there are.
		sort.Slice(x.cves, func(i, j int) bool { return newerCVE(x.cves[i], x.cves[j]) })
		x.kev = uniq(sortedCopy(x.kev))
		named := append(append([]string(nil), x.kev...), x.cves...)
		if named = uniq(named); len(named) > 25 {
			named = named[:25]
		}
		cves = append(cves, named...)
		for _, c := range x.kev {
			if id, ok := r.kevEv(c); ok {
				kev = append(kev, c)
				ev = append(ev, id)
			}
		}
		ev = append(ev, r.feedEv("ssvc", "cve:"+x.note, fmt.Sprintf("CVE record %s about %s: %s", x.note, f.p.Name, firstN(x.title, 160))))
		hits = append(hits, x)
	}
	checked := fmt.Sprintf("%s compared with the public CVE records (%s)", plural(len(found), "program", "programs"), listLimit(all, 8))
	if len(hits) == 0 {
		r.check(h.Name, name, "pass", checked+": no record names a version installed here.")
		return
	}
	var lines, substance, names []string
	facts := map[string]string{}
	sev := "low"
	java := false
	for _, x := range hits {
		fix := "the records name no fixed version"
		switch {
		case x.p.Java:
			fix = "update to a release later than " + x.fixed
		case x.fixed != "" && x.others > 0:
			fix = fmt.Sprintf("update to %s or later; %s only a newer line of releases as fixed, up to %s", x.fixed, plural(x.others, "record names", "records name"), x.other)
		case x.fixed != "":
			fix = "update to " + x.fixed + " or later"
		case x.other != "":
			fix = "the records name only a newer line of releases as fixed, up to " + x.other
		}
		line := fmt.Sprintf("%s %s: %s, the newest %s (%s)", x.p.Name, x.v, plural(len(x.cves), "record names", "records name")+" this version", x.note, fix)
		if len(x.kev) > 0 {
			line += "; CISA lists " + listLimit(x.kev, 3) + " as used in attacks"
		}
		lines = append(lines, line)
		substance = append(substance, x.p.Name)
		names = append(names, x.p.Name)
		facts["program_"+x.p.ID+"_"+x.v] = x.fixed
		if x.sev == "critical" || x.sev == "high" {
			sev = maxSev(sev, "medium")
		}
		java = java || x.p.Java
	}
	if len(kev) > 0 {
		sev = "high"
	}
	names = uniq(names)
	r.check(h.Name, name, "fail", fmt.Sprintf("%s: %s installed in a version a record names as affected.", checked, listLimit(names, 6)))
	detail := "Compared on this machine with the public CVE records, by name and version:\n- " + strings.Join(lines, "\n- ") +
		"\nThis says the version installed is one a record names. It does not say the weakness can be reached on " + h.Name + ": that depends on how the program is used."
	if java {
		detail += " For Java, the records are Oracle's and name Oracle's releases; other builds of the same version (OpenJDK, Temurin, Microsoft's) carry the same code as a rule, and are counted the same."
	}
	r.add(Finding{
		Key: "programs/" + h.Name + "/versions", Host: h.Name, Category: "package-vulns", Severity: bump(sev, h.Criticality, "high"),
		Title:  fmt.Sprintf("%s on %s %s a version with published weaknesses", plural(len(names), "program", "programs"), h.Name, map[bool]string{true: "is", false: "are"}[len(names) == 1]),
		Detail: detail,
		Recommendation: "Update " + listLimit(names, 6) + ". whitehat can do it for you with winget, the package manager that comes with Windows: \"Fix this\" on the page, or `whitehat fix -key programs/" + h.Name + "/versions`. " +
			"It updates every program winget has a newer version of, then reads " + h.Name + " again; a program that is open, or that winget has no newer version of, is left and stays in this finding: update that one from its maker's site. " +
			"To have whitehat keep programs up to date every day by itself, tick \"Windows: update installed programs through winget\" under Settings. " +
			"A program you no longer use is better removed than updated.",
		// whitehat's own fix (internal/remediate, program-updates): winget,
		// which checks each installer against the hash its source records. It
		// is partial by nature, so only the next collection clears the finding.
		Fixes:        []Fix{{"control", "program-updates"}},
		FixesPartial: true,
		Evidence:     ev,
		CVEs:         uniq(cves),
		KEV:          uniq(kev),
		Facts:        facts,
		Substance:    uniq(substance),
	})
}

// newerCVE orders CVE numbers by year, then by number; anything is newer
// than "".
func newerCVE(a, b string) bool {
	if b == "" {
		return true
	}
	pa, pb := strings.SplitN(a, "-", 3), strings.SplitN(b, "-", 3)
	if len(pa) != 3 || len(pb) != 3 {
		return a > b
	}
	if pa[1] != pb[1] {
		return pa[1] > pb[1]
	}
	if len(pa[2]) != len(pb[2]) {
		return len(pa[2]) > len(pb[2])
	}
	return pa[2] > pb[2]
}

func catalogNames() string {
	var n []string
	for _, p := range feeds.Catalog {
		n = append(n, p.Name)
	}
	sort.Strings(n)
	return strings.Join(n, ", ")
}
