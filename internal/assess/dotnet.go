package assess

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
	"whitehat/internal/winver"
)

// Microsoft lists the .NET Framework apart from Windows in its monthly
// releases ("Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11 version
// 26H2") and ships its fixes as an update of their own. Installing that update
// does not change the Windows build, so windowsUpdates cannot see whether it
// is there; this check reads the list of installed updates instead.

var dotnetName = regexp.MustCompile(`(?i)^Microsoft \.NET Framework (.+?) on (Windows .+)$`)

// dotnetCoverage is said once when any computer's .NET Framework updates were
// judged.
const dotnetCoverage = "whitehat does not read which .NET Framework 4.x is installed or whether .NET Framework 3.5 is turned on. It goes by the .NET Framework updates in a computer's list of installed updates: where Microsoft lists more than one .NET Framework package for a Windows version, the packages the computer has updates for are the ones judged, and one of them brought up to date counts."

// dotnetKB is one .NET Framework update.
type dotnetKB struct {
	kb    string   // the number alone, without "KB"
	url   string   // where Microsoft offers it
	month string   // the newest downloaded release that names it
	fixed []string // the .NET file versions it brings, e.g. 2.0.50727.9192 and 4.8.10011.0
}

// dotnetNeed is a .NET Framework update that one CVE names for one product.
type dotnetNeed struct {
	product string
	dotnetKB
}

type dotnetMissing struct {
	doc       *feeds.MSRCDoc
	cves      []string
	exploited []string
	critical  int
	needs     []dotnetNeed
}

// dotnetProducts returns the .NET Framework products of one Windows version in
// a monthly release, by product ID.
func dotnetProducts(d *feeds.MSRCDoc, osName string) map[string]string {
	out := map[string]string{}
	for id, name := range d.Products {
		name = strings.TrimSpace(name)
		if m := dotnetName.FindStringSubmatch(name); m != nil && strings.EqualFold(strings.TrimSpace(m[2]), osName) {
			out[id] = name
		}
	}
	return out
}

// kbNumber returns an update's number without "KB", or "" when it is not one.
func kbNumber(s string) string {
	s = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "KB")
	if s == "" {
		return ""
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return s
}

// dotnetNeeds returns the .NET Framework updates a CVE names for the given
// products.
func dotnetNeeds(vu feeds.MSRCVuln, prods map[string]string, month string) []dotnetNeed {
	var out []dotnetNeed
	for _, f := range vu.Fixes {
		kb := kbNumber(f.KB)
		if kb == "" || strings.Contains(strings.ToLower(f.SubType), "hotpatch") {
			continue
		}
		for _, id := range f.ProductIDs {
			if name, ok := prods[id]; ok {
				out = append(out, dotnetNeed{product: name, dotnetKB: dotnetKB{kb: kb, url: f.URL, month: month, fixed: f.FixedBuilds}})
			}
		}
	}
	return out
}

// dotnetCatalogue lists, for each .NET Framework product of one Windows
// version, every update the downloaded releases name for it. The releases come
// newest first.
func dotnetCatalogue(docs []*feeds.MSRCDoc, osName string) map[string][]dotnetKB {
	out := map[string][]dotnetKB{}
	for _, d := range docs {
		prods := dotnetProducts(d, osName)
		if len(prods) == 0 {
			continue
		}
		for _, vu := range d.Vulns {
			for _, n := range dotnetNeeds(vu, prods, d.ID) {
				out[n.product] = addDotnetKB(out[n.product], n.dotnetKB)
			}
		}
	}
	return out
}

func addDotnetKB(list []dotnetKB, k dotnetKB) []dotnetKB {
	for i := range list {
		if list[i].kb == k.kb {
			list[i].fixed = uniq(sortedCopy(append(append([]string{}, list[i].fixed...), k.fixed...)))
			return list
		}
	}
	k.fixed = uniq(sortedCopy(k.fixed))
	return append(list, k)
}

// installedUpdate is one row of the list of installed updates.
type installedUpdate struct{ description, installedOn string }

// installedKBs reads the list of installed updates, by number. ok is false
// when the list was not collected or is empty: Windows always lists some
// updates, so an empty list says nothing about what is missing.
func installedKBs(s *snapshot.Snapshot) (map[string]installedUpdate, bool) {
	out := map[string]installedUpdate{}
	for _, row := range s.Rows("patches") {
		if kb := kbNumber(row["hotfix_id"]); kb != "" {
			out[kb] = installedUpdate{strings.TrimSpace(row["description"]), strings.TrimSpace(row["installed_on"])}
		}
	}
	return out, len(out) > 0
}

// dotnetLines keeps the newest file version on each .NET version line (2.0,
// 3.0, 4.8).
func dotnetLines(builds []string) map[string]string {
	out := map[string]string{}
	for _, b := range builds {
		p := strings.SplitN(b, ".", 3)
		if len(p) < 3 {
			continue
		}
		line := p[0] + "." + p[1]
		if cur, ok := out[line]; !ok || winver.CompareBuild(b, cur) > 0 {
			out[line] = b
		}
	}
	return out
}

// sameOrNewer reports whether an update that brings the .NET files to have is
// the same as or newer than one that brings them to need: the two share at
// least one version line, and on every line they share, have is not older.
// An update names only the lines it changes, so a line only one of them names
// is not compared.
func sameOrNewer(have, need []string) bool {
	h, n := dotnetLines(have), dotnetLines(need)
	shared := false
	for line, nb := range n {
		hb, ok := h[line]
		if !ok {
			continue
		}
		shared = true
		if winver.CompareBuild(hb, nb) < 0 {
			return false
		}
	}
	return shared
}

// newestNeed returns, of needs for one product, the one whose update is the
// newest.
func newestNeed(needs []dotnetNeed) dotnetNeed {
	best := needs[0]
	for _, n := range needs[1:] {
		if sameOrNewer(n.fixed, best.fixed) && !sameOrNewer(best.fixed, n.fixed) {
			best = n
		}
	}
	return best
}

// windowsDotNet looks for the .NET Framework updates in Microsoft's monthly
// releases in the computer's list of installed updates.
func (r *run) windowsDotNet(h charter.Host, s *snapshot.Snapshot) {
	const check = ".NET Framework updates"
	osName, err := windowsHost(s).DotNetOS()
	if err != nil {
		r.check(h.Name, check, "skip", err.Error())
		return
	}
	docs := r.in.Feeds.MSRC
	if len(docs) == 0 {
		r.check(h.Name, check, "skip", "Microsoft release data not downloaded")
		return
	}
	cat := dotnetCatalogue(docs, osName)
	if len(cat) == 0 {
		r.check(h.Name, check, "skip", "the downloaded Microsoft releases name no .NET Framework update for "+osName)
		return
	}
	inst, ok := installedKBs(s)
	if !ok {
		r.check(h.Name, check, "skip", "the inventory has no list of installed updates")
		r.cover(".NET Framework updates on " + h.Name + " were not checked: the inventory has no list of installed updates.")
		return
	}
	r.cover(dotnetCoverage)

	// The .NET Framework packages this computer shows it has are those with
	// one of their updates installed. Only those are judged, so an update for
	// a package it does not have (4.8 beside 4.8.1) is not asked for.
	owned := map[string]bool{}
	var have []string
	for p, kbs := range cat {
		for _, k := range kbs {
			if _, ok := inst[k.kb]; ok {
				owned[p] = true
				have = append(have, "KB"+k.kb)
			}
		}
	}
	have = uniq(sortedCopy(have))
	done := func(n dotnetNeed) bool {
		if _, ok := inst[n.kb]; ok {
			return true
		}
		for _, k := range cat[n.product] {
			if _, ok := inst[k.kb]; ok && sameOrNewer(k.fixed, n.fixed) {
				return true
			}
		}
		return false
	}

	seen := map[string]bool{}
	var miss []dotnetMissing
	var newest *feeds.MSRCDoc
	for _, d := range docs {
		prods := dotnetProducts(d, osName)
		if len(prods) == 0 {
			continue
		}
		if newest == nil {
			newest = d
		}
		m := dotnetMissing{doc: d}
		for _, vu := range d.Vulns {
			needs := dotnetNeeds(vu, prods, d.ID)
			// A CVE that Microsoft revised is listed again in a later
			// release; the newest listing is the one judged.
			if len(needs) == 0 || seen[vu.CVE] {
				continue
			}
			seen[vu.CVE] = true
			judged := needs
			if len(owned) > 0 {
				judged = nil
				for _, n := range needs {
					if owned[n.product] {
						judged = append(judged, n)
					}
				}
				if len(judged) == 0 {
					continue
				}
			}
			fixed := false
			for _, n := range judged {
				if done(n) {
					fixed = true
					break
				}
			}
			if fixed {
				continue
			}
			m.cves = append(m.cves, vu.CVE)
			m.needs = append(m.needs, judged...)
			_, inKEV := r.in.Feeds.KEV.Get(vu.CVE)
			if vu.Exploited || inKEV {
				m.exploited = append(m.exploited, vu.CVE)
			}
			if strings.EqualFold(vu.Severity, "Critical") {
				m.critical++
			}
			n := r.note(vu.CVE)
			n.addHost(h.Name)
			n.MSRC = appendMSRC(n.MSRC, MSRCRef{Month: d.ID, Title: vu.Title, Severity: vu.Severity, KB: judged[0].kb, Exploited: vu.Exploited})
		}
		if len(m.cves) > 0 {
			miss = append(miss, m)
		}
	}
	if len(miss) == 0 {
		note := "every .NET Framework fix through " + newest.ID + " is installed"
		if len(have) > 0 {
			note += " (" + strings.Join(have, ", ") + ")"
		}
		r.check(h.Name, check, "pass", note)
		return
	}

	// .NET Framework updates are cumulative too: per package, the newest
	// update missing brings every fix. The package named first is one the
	// computer has, then the one with 4.8.1 (what current Windows ships).
	byProduct := map[string][]dotnetNeed{}
	for _, m := range miss {
		for _, n := range m.needs {
			byProduct[n.product] = append(byProduct[n.product], n)
		}
	}
	var picks []dotnetNeed
	for _, needs := range byProduct {
		picks = append(picks, newestNeed(needs))
	}
	rank := func(n dotnetNeed) int {
		switch {
		case owned[n.product]:
			return 0
		case strings.Contains(n.product, "4.8.1"):
			return 1
		}
		return 2
	}
	sort.Slice(picks, func(i, j int) bool {
		if a, b := rank(picks[i]), rank(picks[j]); a != b {
			return a < b
		}
		return picks[i].product < picks[j].product
	})
	act := picks[0]

	var all, exploited, months []string
	crit := 0
	ev := []string{r.snapEv(s, "os_version"), r.snapEv(s, "patches")}
	if s.Has("windows_build") {
		ev = append(ev, r.snapEv(s, "windows_build"))
	}
	for _, m := range miss {
		all = append(all, m.cves...)
		exploited = append(exploited, m.exploited...)
		crit += m.critical
		months = append(months, m.doc.ID)
		kbs := map[string]bool{}
		for _, n := range m.needs {
			if kbs[n.kb] {
				continue
			}
			kbs[n.kb] = true
			ev = append(ev, r.feedEv("msrc/"+m.doc.ID, "msrc:"+m.doc.ID+":KB"+n.kb,
				fmt.Sprintf("%s: KB%s brings %s to %s", m.doc.ID, n.kb, n.product, strings.Join(n.fixed, " and "))))
		}
	}
	all, exploited = uniq(sortedCopy(all)), uniq(sortedCopy(exploited))
	var kevList []string
	for _, c := range exploited {
		if id, ok := r.kevEv(c); ok {
			ev = append(ev, id)
			kevList = append(kevList, c)
		}
	}
	sev := "high"
	if len(exploited) > 0 {
		sev = "critical"
	} else if crit == 0 {
		sev = "medium"
	}

	detail := fmt.Sprintf("%s runs %s. Microsoft ships fixes for the .NET Framework as an update of their own, apart from the Windows cumulative update, and installing it does not change the Windows build, so whitehat looks for it in %s's list of installed updates. Microsoft's releases for %s fix %s in the .NET Framework there with updates that are not installed",
		h.Name, osName, h.Name, strings.Join(months, ", "), plural(len(all), "vulnerability", "vulnerabilities"))
	if crit > 0 {
		detail += fmt.Sprintf(", %d rated Critical", crit)
	}
	detail += "."
	if len(exploited) > 0 {
		detail += fmt.Sprintf(" Already exploited in the wild (marked by Microsoft or listed by CISA): %s.", strings.Join(exploited, ", "))
	}
	if len(have) > 0 {
		detail += " Installed .NET Framework updates of these releases: " + strings.Join(have, ", ") + ", but not KB" + act.kb + " or a later one for " + act.product + "."
	} else {
		detail += " None of the .NET Framework updates these releases name is installed."
	}
	if len(picks) > 1 {
		var alt []string
		for _, p := range picks {
			alt = append(alt, "KB"+p.kb+" for "+p.product)
		}
		detail += " Microsoft lists more than one .NET Framework package for " + osName + "; the update needed is the one for the package " + h.Name + " has: " + strings.Join(alt, ", or ") + "."
	}
	if extra := unknownRecentUpdates(docs, inst, act.month); len(extra) > 0 {
		detail += " Installed since Microsoft's " + act.month + " release, and not named in its security releases: " + listLimit(extra, 3) + ". If one of them is a newer .NET Framework update (a preview, for example), this finding clears once a later release names it."
	}

	where := "the Microsoft Update Catalog"
	if act.url != "" {
		where += " (" + act.url + ")"
	}
	rec := fmt.Sprintf("On %s, open Settings, Windows Update and choose Check for updates, then install the .NET Framework update KB%s it offers. If it is not offered, download KB%s for %s from %s. Afterwards KB%s, or a later .NET Framework update, is in the list of installed updates (Settings, Windows Update, Update history), and whitehat sees it at the next collection.",
		h.Name, act.kb, act.kb, act.product, where, act.kb)
	facts := map[string]string{"product": act.product, "kb": "KB" + act.kb, "month": act.month, "installed": "none"}
	if len(have) > 0 {
		facts["installed"] = strings.Join(have, ", ")
	}
	if act.url != "" {
		facts["url"] = act.url
	}
	note := fmt.Sprintf("needs KB%s (%s) for %s", act.kb, act.month, act.product)
	if until, ok := updatesPausedUntil(s); ok {
		day := until.Format("2006-01-02")
		detail += " Windows Update is paused on " + h.Name + " until " + day + ", which is why the update has not been installed."
		rec = "On " + h.Name + ", open Settings, Windows Update and choose Resume updates. " + rec
		facts["paused_until"] = day
		note += "; Windows Update is paused until " + day
		ev = append(ev, r.snapEv(s, "windows_update_pause"))
	}
	r.check(h.Name, check, "fail", note)
	r.add(Finding{
		Key: "windows/" + h.Name + "/dotnet", Host: h.Name, Category: "windows-updates", Severity: bump(sev, h.Criticality, "critical"),
		Title:          fmt.Sprintf("%s is missing Microsoft's %s .NET Framework security update (KB%s)", h.Name, act.month, act.kb),
		Detail:         detail,
		Recommendation: rec,
		Skill:          "windows-cumulative-update",
		Evidence:       ev,
		CVEs:           all,
		KEV:            kevList,
		Facts:          facts,
	})
}

// unknownRecentUpdates names the installed updates of type "Update" that no
// downloaded release names and that were installed on or after the day the
// given release came out. Windows keeps only the newest .NET Framework update
// in its list, so a preview installed after a security update takes its
// place there.
func unknownRecentUpdates(docs []*feeds.MSRCDoc, inst map[string]installedUpdate, month string) []string {
	var since time.Time
	known := map[string]bool{}
	for _, d := range docs {
		if d.ID == month {
			since, _ = time.Parse(time.RFC3339, strings.TrimSpace(d.Released))
		}
		for _, vu := range d.Vulns {
			for _, f := range vu.Fixes {
				known[kbNumber(f.KB)] = true
			}
		}
	}
	if since.IsZero() {
		return nil
	}
	day := since.Truncate(24 * time.Hour)
	var out []string
	for kb, u := range inst {
		if known[kb] || !strings.EqualFold(u.description, "Update") {
			continue
		}
		on, err := time.Parse("1/2/2006", u.installedOn)
		if err != nil || on.Before(day) {
			continue
		}
		out = append(out, "KB"+kb+" ("+on.Format("2006-01-02")+")")
	}
	sort.Strings(out)
	return out
}
