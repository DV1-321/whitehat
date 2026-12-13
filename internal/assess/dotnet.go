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
const dotnetCoverage = "whitehat does not read which .NET Framework 4.x is installed or whether .NET Framework 3.5 is turned on. It goes by the .NET Framework updates in a computer's list of installed updates: where Microsoft lists alternative packages for a Windows version (3.5 AND 4.8, or 3.5 AND 4.8.1), the one the computer has an update for is judged; separate packages (3.5, and 4.8.1, on Windows 11 version 26H1) are judged each, and 4.8.1 on Windows 11 always."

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

	newest := newestDotnetDoc(docs, osName)
	j := newDotnetJudge(docs, osName, cat, inst, newest)
	miss := r.dotnetMisses(h, docs, osName, j)
	unsure := ""
	if len(j.unsure) > 0 {
		unsure = listLimit(j.unknown, 3) + ", installed after Microsoft's " + newest + " release and named in none of the downloaded releases, may be a newer .NET Framework update"
	}
	switch {
	case len(miss) > 0:
		r.dotnetFinding(h, s, osName, docs, j, miss, unsure)
	case unsure != "":
		r.check(h.Name, check, "skip", "none of the .NET Framework updates the releases name is installed, and "+unsure+"; whitehat judges again once a release names it")
		r.cover(".NET Framework updates on " + h.Name + " were not judged: " + unsure + ". Download Microsoft's newest release data (whitehat feeds) and assess again.")
	default:
		note := "every .NET Framework fix through " + newest + " is installed"
		if have := j.have(); len(have) > 0 {
			note += " (" + strings.Join(have, ", ") + ")"
		}
		r.check(h.Name, check, "pass", note)
	}
}

// newestDotnetDoc names the newest release that lists a .NET Framework
// product of the Windows version. The releases come newest first.
func newestDotnetDoc(docs []*feeds.MSRCDoc, osName string) string {
	for _, d := range docs {
		if len(dotnetProducts(d, osName)) > 0 {
			return d.ID
		}
	}
	return ""
}

// dotnetMisses returns, per release, the CVEs whose .NET Framework fix the
// computer does not have.
func (r *run) dotnetMisses(h charter.Host, docs []*feeds.MSRCDoc, osName string, j *dotnetJudge) []dotnetMissing {
	seen := map[string]bool{}
	var miss []dotnetMissing
	for _, d := range docs {
		prods := dotnetProducts(d, osName)
		if len(prods) == 0 {
			continue
		}
		listed := dotnetNamed(d, prods)
		m := dotnetMissing{doc: d}
		for _, vu := range d.Vulns {
			needs := dotnetNeeds(vu, prods, d.ID)
			// A CVE that Microsoft revised is listed again in a later
			// release; the newest listing is the one judged.
			if len(needs) == 0 || seen[vu.CVE] {
				continue
			}
			seen[vu.CVE] = true
			if open := j.open(needs, listed); len(open) > 0 {
				r.dotnetMiss(&m, h, vu, open)
			}
		}
		if len(m.cves) > 0 {
			miss = append(miss, m)
		}
	}
	return miss
}

func (r *run) dotnetMiss(m *dotnetMissing, h charter.Host, vu feeds.MSRCVuln, open []dotnetNeed) {
	m.cves = append(m.cves, vu.CVE)
	m.needs = append(m.needs, open...)
	if _, inKEV := r.in.Feeds.KEV.Get(vu.CVE); vu.Exploited || inKEV {
		m.exploited = append(m.exploited, vu.CVE)
	}
	if strings.EqualFold(vu.Severity, "Critical") {
		m.critical++
	}
	n := r.note(vu.CVE)
	n.addHost(h.Name)
	n.MSRC = appendMSRC(n.MSRC, MSRCRef{Month: m.doc.ID, Title: vu.Title, Severity: vu.Severity, KB: open[0].kb, Exploited: vu.Exploited})
}

// dotnetFinding reports the .NET Framework updates a computer is missing.
func (r *run) dotnetFinding(h charter.Host, s *snapshot.Snapshot, osName string, docs []*feeds.MSRCDoc, j *dotnetJudge, miss []dotnetMissing, unsure string) {
	picks, alts := j.choose(miss)
	var kbs, kbWords, prodWords []string
	for _, p := range picks {
		kbs = append(kbs, "KB"+p.kb)
		kbWords = append(kbWords, "KB"+p.kb+" for "+p.product)
		prodWords = append(prodWords, p.product)
	}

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
		ev = append(ev, r.dotnetEvidence(m)...)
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
	have := j.have()
	if len(have) > 0 {
		detail += " Installed .NET Framework updates of these releases: " + strings.Join(have, ", ") + ", but not " + strings.Join(kbWords, " and ") + ", or a later one."
	} else {
		detail += " None of the .NET Framework updates these releases name is installed."
	}
	if len(picks) > 1 {
		detail += " Microsoft ships the .NET Framework for " + osName + " as separate packages, and each needs its own update."
	}
	if len(alts) > 0 {
		var alt []string
		for _, p := range alts {
			alt = append(alt, "KB"+p.kb+" for "+p.product)
		}
		detail += " If " + h.Name + " has another .NET Framework version than the one named, its update is " + strings.Join(alt, ", or ") + "."
	}
	if unsure != "" {
		detail += " Not judged: " + unsure + "."
	}

	month := newestMonth(docs, picks)
	rec := dotnetRecommendation(h.Name, picks)
	facts := map[string]string{"product": strings.Join(prodWords, " and "), "kb": strings.Join(kbs, ", "), "month": month, "installed": "none"}
	if len(have) > 0 {
		facts["installed"] = strings.Join(have, ", ")
	}
	if picks[0].url != "" {
		facts["url"] = picks[0].url
	}
	note := fmt.Sprintf("needs %s (%s)", strings.Join(kbWords, " and "), month)
	if until, ok := updatesPausedUntil(s); ok {
		day := until.Format("2006-01-02")
		detail += " Windows Update is paused on " + h.Name + " until " + day + ", which is why the update has not been installed."
		rec = "On " + h.Name + ", open Settings, Windows Update and choose Resume updates. " + rec
		facts["paused_until"] = day
		note += "; Windows Update is paused until " + day
		ev = append(ev, r.snapEv(s, "windows_update_pause"))
	}
	r.check(h.Name, ".NET Framework updates", "fail", note)
	r.add(Finding{
		Key: "windows/" + h.Name + "/dotnet", Host: h.Name, Category: "windows-updates", Severity: bump(sev, h.Criticality, "critical"),
		Title:          dotnetTitle(h.Name, month, kbs),
		Detail:         detail,
		Recommendation: rec,
		Skill:          "windows-cumulative-update",
		Evidence:       ev,
		CVEs:           all,
		KEV:            kevList,
		Facts:          facts,
	})
}

// dotnetEvidence cites, once each, the updates one release names for what is
// missing.
func (r *run) dotnetEvidence(m dotnetMissing) []string {
	var ev []string
	seen := map[string]bool{}
	for _, n := range m.needs {
		if seen[n.kb] {
			continue
		}
		seen[n.kb] = true
		ev = append(ev, r.feedEv("msrc/"+m.doc.ID, "msrc:"+m.doc.ID+":KB"+n.kb,
			fmt.Sprintf("%s: KB%s brings %s to %s", m.doc.ID, n.kb, n.product, strings.Join(n.fixed, " and "))))
	}
	return ev
}

// newestMonth names the newest release among the updates picked. The releases
// come newest first.
func newestMonth(docs []*feeds.MSRCDoc, picks []dotnetNeed) string {
	for _, d := range docs {
		for _, p := range picks {
			if p.month == d.ID {
				return d.ID
			}
		}
	}
	return picks[0].month
}

func dotnetRecommendation(host string, picks []dotnetNeed) string {
	var kbs, where []string
	for _, p := range picks {
		kbs = append(kbs, "KB"+p.kb)
		w := "KB" + p.kb + " for " + p.product
		if p.url != "" {
			w += " (" + p.url + ")"
		}
		where = append(where, w)
	}
	what, subj, obj, later := "the .NET Framework update", "it is", "it", "a later .NET Framework update, is"
	if len(picks) > 1 {
		what, subj, obj, later = "the .NET Framework updates", "they are", "them", "later .NET Framework updates, are"
	}
	named := strings.Join(kbs, " and ")
	return fmt.Sprintf("On %s, open Settings, Windows Update and choose Check for updates, then install %s %s it offers. If %s not offered, download %s from the Microsoft Update Catalog: %s. Afterwards %s, or %s in the list of installed updates (Settings, Windows Update, Update history), and whitehat sees it at the next collection.",
		host, what, named, subj, obj, strings.Join(where, "; "), named, later)
}

func dotnetTitle(host, month string, kbs []string) string {
	if len(kbs) == 1 {
		return fmt.Sprintf("%s is missing Microsoft's %s .NET Framework security update (%s)", host, month, kbs[0])
	}
	return fmt.Sprintf("%s is missing Microsoft's %s .NET Framework security updates (%s)", host, month, strings.Join(kbs, " and "))
}

// msrcTime reads a release date. Microsoft writes it without a time zone
// ("2026-12-08T08:00:00"), which is read as UTC.
func msrcTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	if t, err := time.Parse("2006-01-02T15:04:05", s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// unknownRecentUpdates names the installed updates of type "Update" that no
// downloaded release names and that were installed on or after the day the
// given release came out. Windows keeps only the newest .NET Framework update
// in its list, so a newer one (next month's, or a preview) takes the place
// of the one a release names.
func unknownRecentUpdates(docs []*feeds.MSRCDoc, inst map[string]installedUpdate, month string) []string {
	var since time.Time
	known := map[string]bool{}
	for _, d := range docs {
		if d.ID == month {
			since, _ = msrcTime(d.Released)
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
