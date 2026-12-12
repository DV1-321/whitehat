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
	seen := map[string]bool{}
	var found []installed
	for _, row := range s.Rows("programs") {
		p, v, ok := feeds.InstalledProduct(row["name"], row["version"])
		if !ok || seen[p.ID+" "+v] {
			continue
		}
		seen[p.ID+" "+v] = true
		found = append(found, installed{p, v})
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

	var hits []programHit
	var cves, kev []string
	ev := []string{r.snapEv(s, "programs")}
	for _, f := range found {
		x := programHit{installed: f}
		// An OpenJDK build that patches a release out of turn, as that release.
		x.as = r.in.Feeds.Products.Compared(f.p, f.v)
		for _, c := range r.in.Feeds.Products.For(f.p.ID) {
			if ok, fixed := c.Affects(x.as, f.p); ok {
				_, inKEV := r.in.Feeds.KEV.Get(c.CVE)
				x.add(c, fixed, inKEV)
			}
		}
		// A line its maker no longer updates counts even when no record names
		// the release: none will again (feeds.Product.Ended).
		first := strings.SplitN(f.v, ".", 2)[0]
		if e := f.p.Ended[first]; e != "" && feeds.CompareVersions(f.v, e) <= 0 {
			x.ended = e
		}
		if len(x.cves) == 0 && x.ended == "" {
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
		if x.note != "" {
			ev = append(ev, r.feedEv("ssvc", "cve:"+x.note, fmt.Sprintf("CVE record %s about %s: %s", x.note, f.p.Name, firstN(x.title, 160))))
		}
		if x.ended != "" {
			ev = append(ev, r.ruleEv(f.p.ID+"-"+first+"-ended", fmt.Sprintf("%s %s is a line of releases %s no longer updates; the last release of it was %s", f.p.Name, first, x.maker(), x.ended), f.p.EndedSource))
		}
		hits = append(hits, x)
	}
	checked := fmt.Sprintf("%s compared with the public CVE records (%s)", plural(len(found), "program", "programs"), listLimit(all, 8))
	if len(hits) == 0 {
		r.check(h.Name, name, "pass", checked+": no record names a version installed here.")
		return
	}
	var lines, names, stuck []string
	facts := map[string]string{}
	sev := "low"
	java, ended, recorded := false, false, false
	for _, x := range hits {
		recorded = recorded || len(x.cves) > 0
		fix, cannot := x.advice()
		line := fmt.Sprintf("%s %s: %s, the newest %s (%s)", x.p.Name, x.v, plural(len(x.cves), "record names", "records name")+" this version", x.note, fix)
		if len(x.cves) == 0 {
			line = fmt.Sprintf("%s %s: no record names this version (%s)", x.p.Name, x.v, fix)
		}
		if x.as != x.v && len(x.cves) > 0 {
			line += fmt.Sprintf("; %s only undoes a regression of %s, out of turn, and carries none of the fixes after it, so it counts as %s", x.v, x.as, x.as)
		}
		ended = ended || x.ended != ""
		if len(x.kev) > 0 {
			line += "; CISA lists " + listLimit(x.kev, 3) + " as used in attacks"
		}
		lines = append(lines, line)
		names = append(names, x.p.Name)
		if cannot != "" {
			stuck = append(stuck, cannot)
		}
		// The model's summary sees only the facts, so the fact says what the
		// advice says: a release after the last affected one, or a newer line.
		fact := x.fixed
		switch {
		case cannot != "" || x.noFix > 0 || x.fixed == "" && x.others > 0:
			fact = "a newer line of releases"
		case x.after:
			fact = feeds.LaterThan + x.fixed
		}
		facts["program_"+x.p.ID+"_"+x.v] = fact
		if x.sev == "critical" || x.sev == "high" {
			sev = maxSev(sev, "medium")
		}
		java = java || x.p.Java
	}
	if len(kev) > 0 {
		sev = "high"
	}
	names = uniq(names)
	what := "a version a record names as affected"
	if ended {
		what += ", or of a line of releases its maker no longer updates"
	}
	r.check(h.Name, name, "fail", fmt.Sprintf("%s: %s installed in %s.", checked, listLimit(names, 6), what))
	closing := "This says the version installed is one a record names. It does not say the weakness can be reached on " + h.Name + ": that depends on how the program is used."
	switch {
	case !recorded:
		closing = "No record names a version listed here: each is of a line of releases no longer updated, and the weaknesses found since are recorded only for the lines still updated."
	case ended:
		closing = "Where a record names the version installed, this says only that; it does not say the weakness can be reached on " + h.Name + ": that depends on how the program is used. A line no longer updated is named by no record of the weaknesses found since."
	}
	detail := "Compared on this machine with the public CVE records, by name and version:\n- " + strings.Join(lines, "\n- ") + "\n" + closing
	if java {
		detail += " For Java, the records are Oracle's and name Oracle's releases; other builds of the same version (OpenJDK, Temurin, Microsoft's) carry the same code as a rule, and are counted the same. Builds of OpenJDK number each Java 8 update one above Oracle's (8u442 is Oracle's 8u441) and are compared that way; a build that patches a release out of turn (17.0.8.1, 8u265) is compared as the release it patches."
	}
	is := map[bool]string{true: "is", false: "are"}[len(names) == 1]
	title := fmt.Sprintf("%s on %s %s a version with published weaknesses", plural(len(names), "program", "programs"), h.Name, is)
	rec := "Update " + listLimit(names, 6) + ". whitehat can do it for you with winget, the package manager that comes with Windows: \"Fix this\" on the page, or `whitehat fix -key programs/" + h.Name + "/versions`. " +
		"It updates every program winget has a newer version of, then reads " + h.Name + " again; a program that is open, or that winget has no newer version of, is left and stays in this finding: update that one from its maker's site. " +
		"To have whitehat keep programs up to date every day by itself, tick \"Windows: update installed programs through winget\" under Settings of whitehat on " + h.Name + " (there, the same: `whitehat alone -allow program-updates`). "
	// whitehat's own fix (internal/remediate, program-updates): winget, which
	// checks each installer against the hash its source records. It is
	// partial by nature, so only the next collection clears the finding. An
	// update cannot move a program off a line no longer updated, so a finding
	// of such lines alone carries no fix of whitehat's.
	fixes := []Fix{{"control", "program-updates"}}
	if !recorded {
		title = fmt.Sprintf("%s on %s %s of a line of releases no longer updated", plural(len(names), "program", "programs"), h.Name, is)
		rec, fixes = "", nil
	}
	for _, s := range stuck {
		rec += s + " "
	}
	r.add(Finding{
		Key: "programs/" + h.Name + "/versions", Host: h.Name, Category: "package-vulns", Severity: bump(sev, h.Criticality, "high"),
		Title:          title,
		Detail:         detail,
		Recommendation: rec + "A program you no longer use is better removed than updated.",
		Fixes:          fixes,
		FixesPartial:   len(fixes) > 0,
		Evidence:       ev,
		CVEs:           uniq(cves),
		KEV:            uniq(kev),
		Facts:          facts,
		Substance:      names,
	})
}

// installed is one program of the catalog found installed, and its version.
type installed struct {
	p feeds.Product
	v string
}

// programHit is what the records say about one program installed.
type programHit struct {
	installed
	cves, kev   []string
	fixed, sev  string
	note, title string
	// after: fixed is the last affected release, so the fix is a release
	// after it (Java, Node.js).
	after bool
	// other is the highest fixed version named only for a newer line of
	// releases, and others how many records name only such a one. otherAfter:
	// other is the last affected release of that line, as after for fixed.
	other      string
	others     int
	otherAfter bool
	// noFix is how many records say no release of the installed line is
	// fixed.
	noFix int
	// ended is the last release of the installed line when its maker no
	// longer updates it (feeds.Product.Ended).
	ended string
	// as is the version compared with the records (feeds.Products.Compared).
	as string
}

// maker is who the stated tables speak of (feeds.Product.Maker).
func (x programHit) maker() string {
	if x.p.Maker != "" {
		return x.p.Maker
	}
	return "its maker"
}

// add counts one record that names the installed version.
//
// The version to update to is the highest one the records name for the
// installed line of releases (3.12.x for 3.12.10). A record that names only a
// newer line as fixed is counted apart: "update to 3.16" would be wrong advice
// for someone on 3.12.
func (x *programHit) add(c feeds.ProductCVE, fixed string, inKEV bool) {
	x.cves = append(x.cves, c.CVE)
	x.sev = maxSev(x.sev, c.Severity)
	ver, after := strings.CutPrefix(fixed, feeds.LaterThan)
	switch {
	case fixed == feeds.NoFixInLine:
		x.noFix++
	case ver == "":
	case x.p.Java || x.p.SameLine(x.v, ver):
		if n := feeds.CompareVersions(ver, x.fixed); x.fixed == "" || n > 0 {
			x.fixed, x.after = ver, after
		} else if n == 0 && after {
			x.after = true
		}
	default:
		x.others++
		if n := feeds.CompareVersions(ver, x.other); x.other == "" || n > 0 {
			x.other, x.otherAfter = ver, after
		} else if n == 0 && after {
			x.otherAfter = true
		}
	}
	if inKEV {
		x.kev = append(x.kev, c.CVE)
	}
	if x.title == "" || newerCVE(c.CVE, x.note) {
		x.note, x.title = c.CVE, c.Title
	}
}

// advice says what to update to, and, when no update of the installed line can
// bring the fix, a sentence for the recommendation that says so.
func (x programHit) advice() (fix, stuck string) {
	fixed := x.fixed + " or later"
	if x.after {
		fixed = feeds.LaterThan + x.fixed
	}
	f := strings.SplitN(x.v, ".", 3)
	first, line := f[0], f[0]
	if len(f) > 1 {
		line += "." + f[1] // 3.12 of 3.12.10
	}
	var parts []string
	switch last, ok := x.p.InstallerUntil[line]; {
	// An ended line: even its maker's last release is past help.
	case x.ended != "":
		s := fmt.Sprintf("%s published no update of the %s line after %s", x.maker(), first, x.ended)
		if len(x.cves) == 0 {
			s += ", and " + x.maker() + "'s records name only the lines still updated"
		}
		parts = append(parts, s+": move to a newer line of releases")
		stuck = fmt.Sprintf("%s %s is of a line of releases %s no longer updates, the last release of which was %s: install a newer line of %s, then remove %s %s once nothing needs it.", x.p.Name, x.v, x.maker(), x.ended, x.p.Name, x.p.Name, first)
	case x.fixed == "":
	// A fix "later than" the last release with an installer is past it too.
	// An install past that release is another maker's build (Zulu 7u352),
	// which the sentence would not be true of.
	case ok && feeds.CompareVersions(x.v, last) <= 0 && (feeds.CompareVersions(x.fixed, last) > 0 || x.after && feeds.CompareVersions(x.fixed, last) == 0):
		parts = append(parts, fmt.Sprintf("fixed in %s, but %s published no public Windows installer of the %s line after %s: move to a newer line of releases", fixed, x.maker(), line, last))
		stuck = fmt.Sprintf("No update can clear %s %s: %s published no public Windows installer of the %s line after %s, so install a newer line of %s, then remove %s %s once nothing needs it.", x.p.Name, x.v, x.maker(), line, last, x.p.Name, x.p.Name, line)
	default:
		parts = append(parts, "update to "+fixed)
	}
	if x.noFix > 0 {
		parts = append(parts, fmt.Sprintf("%s no release of the %s.x line as fixed: move to a newer line of releases", plural(x.noFix, "record names", "records name"), first))
	}
	other := x.other
	if x.otherAfter {
		other = feeds.LaterThan + x.other
	}
	switch {
	case x.others > 0 && len(parts) > 0:
		parts = append(parts, fmt.Sprintf("%s only a newer line of releases as fixed, up to %s", plural(x.others, "record names", "records name"), other))
	case x.others > 0:
		parts = append(parts, "the records name only a newer line of releases as fixed, up to "+other)
	}
	if len(parts) == 0 {
		return "the records name no fixed version", stuck
	}
	return strings.Join(parts, "; "), stuck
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
