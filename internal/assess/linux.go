package assess

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/debver"
	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
)

// distro says which distribution's advisories a Linux host is compared with:
// the OSV ecosystem name (Debian:13), or "Ubuntu:24.04", whose advisories are
// Ubuntu's own notices (ubuntu.go). "" is neither.
func distro(s *snapshot.Snapshot) string {
	o := s.First("os_version")
	switch strings.ToLower(o["platform"]) {
	case "debian":
		if o["major"] != "" && o["major"] != "0" {
			return "Debian:" + o["major"]
		}
	case "ubuntu":
		minor, _ := strconv.Atoi(o["minor"])
		return fmt.Sprintf("Ubuntu:%s.%02d", o["major"], minor)
	}
	return ""
}

type pkgVuln struct {
	name, version, fixed string
	cves, kev, unfixed   []string
	maxEPSS              float64
	records              []string
	// For the known-exploited CVEs only: the version that fixes those that
	// have a fix, and the ones with no fix yet. A package's other CVEs may be
	// fixed in a version that does nothing for the exploited one.
	kevFixed   string
	kevUnfixed []string
}

// proxmoxBuildRe matches the version suffixes Proxmox puts on packages it
// builds itself (4.0.2-pve1, 1.5.0+pmx1). Their version numbers do not follow
// Debian's, so comparing them with Debian's fixed versions would mislead.
var proxmoxBuildRe = regexp.MustCompile(`(?i)(pve|pmx|proxmox)\d*`)

// pkgMatches collects, by package, what the advisories say about one host.
type pkgMatches struct {
	r     *run
	host  string
	eco   string
	feed  string // the threat data they are from: osv/Debian, usn/noble
	byPkg map[string]*pkgVuln
	low   int // minor issues the distribution does not plan to fix
}

// add notes that the installed version ver of a package is affected by an
// advisory. fixed is the version that has the fix, or "".
func (m *pkgMatches) add(name, ver, fixed, urgency, id, summary string, cves []string) {
	if urgency == "unimportant" || urgency == "negligible" {
		m.low++
		return
	}
	pv := m.byPkg[name]
	if pv == nil {
		pv = &pkgVuln{name: name, version: ver}
		m.byPkg[name] = pv
	}
	pv.records = append(pv.records, id)
	if fixed == "" {
		pv.unfixed = append(pv.unfixed, cves...)
	} else if pv.fixed == "" || debver.Compare(fixed, pv.fixed) > 0 {
		pv.fixed = fixed
	}
	pv.cves = append(pv.cves, cves...)
	for _, c := range cves {
		if _, ok := m.r.in.Feeds.KEV.Get(c); ok {
			pv.kev = append(pv.kev, c)
			if fixed == "" {
				pv.kevUnfixed = append(pv.kevUnfixed, c)
			} else if pv.kevFixed == "" || debver.Compare(fixed, pv.kevFixed) > 0 {
				pv.kevFixed = fixed
			}
		}
		if sc, ok := m.r.in.Feeds.EPSS.Get(c); ok && sc.Score > pv.maxEPSS {
			pv.maxEPSS = sc.Score
		}
		n := m.r.note(c)
		n.addHost(m.host)
		n.OSV = appendOSV(n.OSV, OSVRef{ID: id, Summary: firstN(summary, 200), Ecosystem: m.eco, Package: name, Fixed: fixed, Urgency: urgency, Feed: m.feed})
	}
}

// line is the package on one line of a finding.
func (pv *pkgVuln) line() string {
	s := fmt.Sprintf("%s %s → %s", pv.name, pv.version, pv.fixed)
	if len(pv.cves) > 0 { // some of Ubuntu's notices name no CVE
		s += " (" + listLimit(pv.cves, 4) + ")"
	}
	return s
}

// list is the packages in the order of their names, each with its lists
// sorted and without repeats.
func (m *pkgMatches) list() []*pkgVuln {
	out := make([]*pkgVuln, 0, len(m.byPkg))
	for _, pv := range m.byPkg {
		pv.cves, pv.kev, pv.unfixed = uniq(sortedCopy(pv.cves)), uniq(sortedCopy(pv.kev)), uniq(sortedCopy(pv.unfixed))
		pv.kevUnfixed = uniq(sortedCopy(pv.kevUnfixed))
		out = append(out, pv)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// packageVulns matches installed Debian/Ubuntu packages against advisories
// downloaded beforehand. Matching happens here, on this machine; the package
// list is never sent anywhere.
func (r *run) packageVulns(h charter.Host, s *snapshot.Snapshot, v *HostView) {
	if !s.Has("deb_packages") || len(s.Rows("deb_packages")) == 0 {
		return
	}
	eco := distro(s)
	switch {
	case eco == "":
		r.check(h.Name, "package advisories", "skip", "not a Debian or Ubuntu system")
	case strings.HasPrefix(eco, "Ubuntu:"):
		r.ubuntuPackages(h, s, v, eco)
	default:
		r.debianPackages(h, s, v, eco)
	}
}

func (r *run) debianPackages(h charter.Host, s *snapshot.Snapshot, v *HostView, eco string) {
	const archive = "Debian"
	if _, ok := r.in.Feeds.OSVZips[archive]; !ok {
		r.check(h.Name, "package advisories", "skip", "OSV "+archive+" data not downloaded")
		r.cover(fmt.Sprintf("Package advisories for %s were not checked: run `whitehat feeds update`.", h.Name))
		return
	}
	installed := map[string]string{}
	var pveBuilt []string
	for _, p := range s.Rows("deb_packages") {
		if !debInstalled(p["status"]) {
			continue
		}
		n := sourceName(p)
		if v.ProxmoxVersion != "" && proxmoxBuildRe.MatchString(sourceVersion(p)) {
			pveBuilt = append(pveBuilt, n)
			continue
		}
		// Two packages of one source can be at different versions (one held
		// back, an upgrade half done). The oldest decides: that one is the
		// weak one, whichever row came first.
		if cur, ok := installed[n]; !ok || debver.Compare(sourceVersion(p), cur) < 0 {
			installed[n] = sourceVersion(p)
		}
	}
	pveBuilt = uniq(sortedCopy(pveBuilt))
	recs, err := r.in.Feeds.OSVRecords(r.ctx, archive, func(e, n string) bool {
		_, ok := installed[n]
		return e == eco && ok
	})
	if err != nil {
		r.check(h.Name, "package advisories", "skip", err.Error())
		return
	}
	m := &pkgMatches{r: r, host: h.Name, eco: eco, feed: "osv/" + archive, byPkg: map[string]*pkgVuln{}}
	have := make([]string, 0, len(installed)) // in a fixed order, so a finding reads the same from run to run
	for name := range installed {
		have = append(have, name)
	}
	sort.Strings(have)
	for _, rec := range recs {
		for _, name := range have {
			ver := installed[name]
			if affected, fixed, urgency := rec.Match(eco, name, ver, debver.Compare); affected {
				m.add(name, ver, fixed, urgency, rec.ID, rec.Summary, rec.CVEs())
			}
		}
	}
	status := r.packageFindings(h, s, v, m)
	r.check(h.Name, "package advisories", status, fmt.Sprintf("%d packages checked against %d OSV advisories for %s: %d with fixes available, %d with no fix yet, %d minor issues the distribution does not plan to fix",
		len(installed), len(recs), eco, v.VulnFixable, v.VulnUnfixed, m.low))
	if v.ProxmoxVersion != "" {
		left := ""
		if len(pveBuilt) > 0 {
			left = fmt.Sprintf(" %s built by Proxmox (%s) were left out of advisory matching, because their version numbers do not follow Debian's.", plural(len(pveBuilt), "package", "packages"), listLimit(pveBuilt, 8))
		}
		r.cover("Proxmox VE's own packages, including its kernel, are not in the Debian advisory data." + left + " On " + h.Name + " they are covered by the pending-updates check.")
	}
}

// packageFindings counts what was matched and raises the findings. It returns
// the status of the check.
func (r *run) packageFindings(h charter.Host, s *snapshot.Snapshot, v *HostView, m *pkgMatches) string {
	pkgEv := r.snapEv(s, "deb_packages")
	var fixable, epssHigh []*pkgVuln
	for _, pv := range m.list() {
		if pv.fixed != "" {
			v.VulnFixable++
		} else {
			v.VulnUnfixed++
		}
		switch {
		case len(pv.kev) > 0:
			v.VulnKEV++
			r.kevPackageFinding(h, pv, m, pkgEv)
		case pv.fixed != "" && pv.maxEPSS >= r.in.Charter.Rules.EPSSThreshold:
			epssHigh = append(epssHigh, pv)
		case pv.fixed != "":
			fixable = append(fixable, pv)
		}
	}
	v.VulnLow = m.low
	if len(epssHigh) > 0 {
		r.pkgGroupFinding(h, m, pkgEv, epssHigh, "epss",
			"high",
			fmt.Sprintf("%s on %s %s fixes for vulnerabilities likely to be exploited soon", plural(len(epssHigh), "package", "packages"), h.Name, map[bool]string{true: "has", false: "have"}[len(epssHigh) == 1]),
			fmt.Sprintf("These packages have security fixes available, and at least one of their vulnerabilities has an EPSS score of %.2f or more (a %.0f%% or higher estimated chance of exploitation in the next 30 days).", r.in.Charter.Rules.EPSSThreshold, r.in.Charter.Rules.EPSSThreshold*100))
	}
	if len(fixable) > 0 {
		r.pkgGroupFinding(h, m, pkgEv, fixable, "fixable",
			"medium",
			fmt.Sprintf("%s on %s %s security fixes available", plural(len(fixable), "package", "packages"), h.Name, map[bool]string{true: "has", false: "have"}[len(fixable) == 1]),
			"These packages have published fixes for known vulnerabilities. None of them is on the known-exploited list or above the EPSS threshold.")
	}
	if v.VulnKEV+len(epssHigh)+len(fixable) > 0 {
		return "fail"
	}
	return "pass"
}
func appendOSV(list []OSVRef, o OSVRef) []OSVRef {
	for _, x := range list {
		if x.ID == o.ID && x.Package == o.Package {
			return list
		}
	}
	return append(list, o)
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// ev records one advisory as evidence: osv:DEBIAN-CVE-…, usn:USN-….
func (m *pkgMatches) ev(id, pkg string) string {
	kind, _, _ := strings.Cut(m.feed, "/")
	dist, _, _ := strings.Cut(m.eco, ":")
	return m.r.feedEv(m.feed, kind+":"+id, fmt.Sprintf("%s advisory %s covering %s (%s)", dist, id, pkg, m.eco))
}

func (r *run) kevPackageFinding(h charter.Host, pv *pkgVuln, m *pkgMatches, pkgEv string) {
	ev := []string{pkgEv}
	for _, id := range pv.records {
		ev = append(ev, m.ev(id, pv.name))
	}
	for _, c := range pv.kev {
		if id, ok := r.kevEv(c); ok {
			ev = append(ev, id)
		}
		if id, _, ok := r.epssEv(c); ok {
			ev = append(ev, id)
		}
	}
	const noFix = "Reduce exposure until a fix is published: limit network access to the affected service, or stop it if you can do without it. Re-run the assessment daily."
	sev := "critical"
	var rec string
	switch {
	case pv.kevFixed == "":
		sev = "high"
		rec = "No fixed version is published yet for this release. " + noFix
	case len(pv.kevUnfixed) > 0:
		rec = fmt.Sprintf("Upgrade %s to %s or later now (see the debian-security-updates skill). That does not fix %s, which has no fixed version yet. %s", pv.name, pv.kevFixed, strings.Join(pv.kevUnfixed, ", "), noFix)
	default:
		rec = fmt.Sprintf("Upgrade %s to %s or later now (see the debian-security-updates skill).", pv.name, pv.kevFixed)
	}
	r.add(Finding{
		Key: "packages/" + h.Name + "/kev/" + pv.name, Host: h.Name, Category: "package-vulns", Severity: sev,
		Title: fmt.Sprintf("%s %s on %s has %s being exploited in the wild", pv.name, pv.version, h.Name, plural(len(pv.kev), "vulnerability", "vulnerabilities")),
		Detail: fmt.Sprintf("The installed %s (version %s) is affected by %s, which CISA lists as known to be exploited: %s.",
			pv.name, pv.version, plural(len(pv.kev), "vulnerability", "vulnerabilities"), strings.Join(pv.kev, ", ")),
		Recommendation: rec,
		Skill:          "debian-security-updates",
		Evidence:       ev,
		CVEs:           pv.cves,
		KEV:            pv.kev,
		Facts:          map[string]string{"package": pv.name, "installed": pv.version, "fixed": pv.kevFixed},
	})
}

func (r *run) pkgGroupFinding(h charter.Host, m *pkgMatches, pkgEv string, list []*pkgVuln, kind, sev, title, intro string) {
	ev := []string{pkgEv}
	var lines, cves []string
	facts := map[string]string{}
	for _, pv := range list {
		lines = append(lines, pv.line())
		cves = append(cves, pv.cves...)
		facts["pkg_"+pv.name] = pv.version + " -> " + pv.fixed
		for _, id := range pv.records {
			ev = append(ev, m.ev(id, pv.name))
		}
		if kind == "epss" {
			for _, c := range pv.cves {
				if id, sc, ok := r.epssEv(c); ok && sc.Score >= r.in.Charter.Rules.EPSSThreshold {
					ev = append(ev, id)
				}
			}
		}
	}
	if kind == "epss" {
		ev = append(ev, "charter:rules")
	}
	r.add(Finding{
		Key: "packages/" + h.Name + "/" + kind, Host: h.Name, Category: "package-vulns", Severity: sev,
		Title:          title,
		Detail:         intro + "\n- " + strings.Join(lines, "\n- "),
		Recommendation: "Install the pending updates on " + h.Name + " (see the debian-security-updates skill).",
		Skill:          "debian-security-updates",
		Evidence:       ev,
		CVEs:           cves,
		Facts:          facts,
	})
}

func isKernelPkg(name string) bool {
	return strings.HasPrefix(name, "proxmox-kernel-") || strings.HasPrefix(name, "pve-kernel-") || strings.HasPrefix(name, "linux-image-")
}

func (r *run) pendingUpdates(h charter.Host, s *snapshot.Snapshot, v *HostView) {
	t, ok := s.Tables["apt_pending"]
	if !ok {
		if s.Has("deb_packages") && len(s.Rows("deb_packages")) > 0 {
			r.check(h.Name, "pending updates", "skip", "apt simulation was not run")
		}
		return
	}
	if t.Error != "" {
		r.check(h.Name, "pending updates", "skip", "apt simulation failed: "+firstN(t.Error, 100))
		return
	}
	// How long since the package lists were refreshed. The collector never
	// runs "apt update" (it changes nothing on a host), so a simulation only
	// knows about updates that existed at the last refresh. The newest of
	// these timestamps is the best sign of one. pkgcache.bin is left out: apt
	// rewrites it on installs too, so it says nothing about a refresh.
	listsAge, listsKnown := time.Duration(0), false
	for _, row := range s.Rows("apt_metadata") {
		if strings.HasSuffix(row["path"], "pkgcache.bin") {
			continue
		}
		if sec, err := strconv.ParseInt(row["mtime"], 10, 64); err == nil && sec > 0 {
			age := s.CollectedAt.Sub(time.Unix(sec, 0))
			if age < 0 {
				age = 0
			}
			if !listsKnown || age < listsAge {
				listsAge, listsKnown = age, true
			}
		}
	}
	if listsKnown {
		v.AptListsAge = fmt.Sprintf("%.0f days", listsAge.Hours()/24)
	}
	listsStale := listsKnown && listsAge > staleListsAfter
	proxmox := v.ProxmoxVersion != ""
	var sec, pve, kernel, other []string
	for _, row := range t.Rows {
		name := row["package"]
		line := fmt.Sprintf("%s %s → %s", name, orDash(row["current"]), row["candidate"])
		origin := strings.ToLower(row["origin"])
		switch {
		case isKernelPkg(name):
			kernel = append(kernel, line)
		case row["security"] == "true":
			sec = append(sec, line)
		case proxmox && strings.Contains(origin, "proxmox"):
			pve = append(pve, line)
		default:
			other = append(other, line)
		}
	}
	v.Pending = len(t.Rows)
	v.PendingSecurity = len(sec)
	if listsStale {
		ev := []string{r.snapEv(s, "apt_pending"), r.snapEv(s, "apt_metadata")}
		r.add(Finding{
			Key: "pending/" + h.Name + "/stale-lists", Host: h.Name, Category: "pending-updates", Severity: bump("low", h.Criticality, "medium"),
			Title:          fmt.Sprintf("%s's package lists show no refresh for %s, so pending updates cannot be confirmed", h.Name, v.AptListsAge),
			Detail:         fmt.Sprintf("The agent lists pending updates by asking apt what it would install, and apt only knows about updates that existed when its package lists were last refreshed. On %s the newest sign of a refresh is %s old. Updates published since then are invisible here, so a short or empty list of pending updates means little.", h.Name, v.AptListsAge),
			Recommendation: "Run `apt update` on " + h.Name + " (on Proxmox VE, check that the pve-daily-update timer is enabled so this happens every day), then collect again.",
			Skill:          "debian-security-updates",
			Evidence:       ev,
			Facts:          map[string]string{"lists_age": v.AptListsAge},
		})
	}
	if len(t.Rows) == 0 {
		switch {
		case listsStale:
			r.check(h.Name, "pending updates", "skip", "apt lists nothing pending, but its package lists are "+v.AptListsAge+" old")
		case !listsKnown:
			r.check(h.Name, "pending updates", "pass", "no pending upgrades (could not tell when the package lists were last refreshed)")
			r.cover("On " + h.Name + " the agent could not tell when apt's package lists were last refreshed; \"no pending updates\" is only as current as the last `apt update`.")
		default:
			r.check(h.Name, "pending updates", "pass", "no pending upgrades; package lists refreshed "+v.AptListsAge+" before collection")
		}
		return
	}
	sev := "low"
	if len(other) > 0 {
		sev = "low"
	}
	if len(pve) > 0 {
		sev = maxSev(sev, "medium")
	}
	if len(sec) > 0 || len(kernel) > 0 {
		sev = maxSev(sev, bump("medium", h.Criticality, "high"))
	}
	var parts []string
	if len(sec) > 0 {
		parts = append(parts, "Security updates:\n- "+strings.Join(sec, "\n- "))
	}
	if len(kernel) > 0 {
		parts = append(parts, "Kernel updates (protect the kernel; need a reboot):\n- "+strings.Join(kernel, "\n- "))
	}
	if len(pve) > 0 {
		parts = append(parts, "Proxmox VE updates (Proxmox ships its security fixes in its regular repository, so treat these as security-relevant):\n- "+strings.Join(pve, "\n- "))
	}
	if len(other) > 0 {
		parts = append(parts, fmt.Sprintf("Other updates: %d (%s)", len(other), listLimit(other, 5)))
	}
	detail := strings.Join(parts, "\n\n")
	if listsStale {
		detail += fmt.Sprintf("\n\nThe package lists show no refresh for %s before collection, so this list is probably incomplete.", v.AptListsAge)
	}
	ev := []string{r.snapEv(s, "apt_pending")}
	if s.Has("apt_metadata") {
		ev = append(ev, r.snapEv(s, "apt_metadata"))
	}
	r.check(h.Name, "pending updates", "fail", fmt.Sprintf("%d pending, %d from security repositories, %d kernel", len(t.Rows), len(sec), len(kernel)))
	r.add(Finding{
		Key: "pending/" + h.Name, Host: h.Name, Category: "pending-updates", Severity: sev,
		Title:          fmt.Sprintf("%s has %s waiting to be installed", h.Name, plural(len(t.Rows), "update", "updates")),
		Detail:         detail,
		Recommendation: "Install them (see the debian-security-updates skill), then reboot if a kernel was updated (see the kernel-reboot skill).",
		Skill:          "debian-security-updates",
		Evidence:       ev,
		Facts:          map[string]string{"pending": strconv.Itoa(len(t.Rows)), "security": strconv.Itoa(len(sec)), "kernel": strconv.Itoa(len(kernel))},
	})
}

// staleListsAfter is how old apt's package lists may be before "nothing
// pending" stops being believable.
const staleListsAfter = 7 * 24 * time.Hour

func orDash(s string) string {
	if s == "" {
		return "(new)"
	}
	return s
}

var kernelPkgRe = regexp.MustCompile(`^(?:proxmox-kernel|pve-kernel|linux-image(?:-unsigned)?)-(\d+\.\d+[^\s]*?)(?:-signed|-unsigned)?$`)

// kernelReboot spots a newer kernel installed than the one running: its
// fixes do nothing until the host reboots.
func (r *run) kernelReboot(h charter.Host, s *snapshot.Snapshot, v *HostView) {
	running := v.Kernel
	if running == "" || !s.Has("deb_packages") {
		return
	}
	newest := ""
	for _, p := range s.Rows("deb_packages") {
		if !debInstalled(p["status"]) {
			continue
		}
		m := kernelPkgRe.FindStringSubmatch(p["name"])
		if m == nil || !strings.Contains(m[1], "-") {
			continue // meta packages like proxmox-kernel-6.17 carry no release
		}
		if newest == "" || debver.Compare(m[1], newest) > 0 {
			newest = m[1]
		}
	}
	if newest == "" {
		return
	}
	if debver.Compare(newest, running) <= 0 {
		r.check(h.Name, "kernel reboot", "pass", "running the newest installed kernel "+running)
		return
	}
	r.check(h.Name, "kernel reboot", "fail", "running "+running+", newest installed "+newest)
	ev := []string{r.snapEv(s, "kernel_info"), r.snapEv(s, "deb_packages")}
	if len(r.in.Charter.JewelsFor(h.Name, "kernel")) > 0 {
		ev = append(ev, "charter:crown-jewels")
	}
	r.add(Finding{
		Key: "kernel/" + h.Name + "/reboot", Host: h.Name, Category: "kernel", Severity: bump("medium", h.Criticality, "high"),
		Title:          h.Name + " is running an older kernel than the one installed",
		Detail:         fmt.Sprintf("The running kernel is %s, but %s is installed. Security fixes in the newer kernel do nothing until the host reboots into it. The host has been up %.0f days.", running, newest, v.UptimeDays),
		Recommendation: "Reboot " + h.Name + " at a convenient time (see the kernel-reboot skill).",
		Skill:          "kernel-reboot",
		Evidence:       ev,
		Facts:          map[string]string{"running": running, "installed": newest},
	})
}

// weakeningArgs are boot options that switch off kernel protections.
var weakeningArgs = map[string]string{
	"mitigations=off":                   "turns off all CPU vulnerability mitigations (Spectre, Meltdown, MDS, L1TF and others)",
	"nopti":                             "turns off kernel page-table isolation (Meltdown protection)",
	"pti=off":                           "turns off kernel page-table isolation (Meltdown protection)",
	"nospectre_v1":                      "turns off Spectre variant 1 protection",
	"nospectre_v2":                      "turns off Spectre variant 2 protection",
	"spectre_v2=off":                    "turns off Spectre variant 2 protection",
	"spectre_v2_user=off":               "turns off Spectre variant 2 protection between user processes",
	"spec_store_bypass_disable=off":     "turns off Speculative Store Bypass protection",
	"l1tf=off":                          "turns off L1 Terminal Fault protection, which isolates virtual machines",
	"mds=off":                           "turns off Microarchitectural Data Sampling protection",
	"tsx_async_abort=off":               "turns off TSX Async Abort protection",
	"mmio_stale_data=off":               "turns off MMIO Stale Data protection",
	"retbleed=off":                      "turns off Retbleed protection",
	"gather_data_sampling=off":          "turns off Gather Data Sampling (Downfall) protection",
	"kvm-intel.vmentry_l1d_flush=never": "stops flushing the L1 cache when entering a VM, weakening VM isolation",
	"nokaslr":                           "turns off kernel address randomization",
	"module.sig_enforce=0":              "allows unsigned kernel modules",
	"apparmor=0":                        "turns off AppArmor",
	"security=none":                     "turns off the kernel's security module",
}

func (r *run) kernelCmdline(h charter.Host, s *snapshot.Snapshot) {
	args := s.First("kernel_info")["arguments"]
	if args == "" {
		return
	}
	var found []string
	for _, a := range strings.Fields(args) {
		if why, ok := weakeningArgs[strings.ToLower(a)]; ok {
			found = append(found, "`"+a+"` "+why)
		}
	}
	if len(found) == 0 {
		r.check(h.Name, "kernel boot options", "pass", "no protection-disabling options")
		return
	}
	r.check(h.Name, "kernel boot options", "fail", fmt.Sprintf("%d protection-disabling options", len(found)))
	extra := ""
	if v := r.res.Hosts[h.Name]; v != nil && v.ProxmoxVersion != "" {
		extra = "On a hypervisor these protections are what keep one virtual machine from reading another's memory."
	}
	r.add(Finding{
		Key: "kernel/" + h.Name + "/cmdline", Host: h.Name, Category: "kernel", Severity: bump("medium", h.Criticality, "high"),
		Title:          h.Name + " boots with kernel protections turned off",
		Detail:         strings.TrimSpace("The kernel command line contains options that disable protections:\n- " + strings.Join(found, "\n- ") + "\n\n" + extra),
		Recommendation: "Remove these options from the boot configuration (on Proxmox VE: /etc/kernel/cmdline for systemd-boot, or GRUB_CMDLINE_LINUX in /etc/default/grub; then run `proxmox-boot-tool refresh` or `update-grub`) and reboot.",
		Evidence: []string{r.snapEv(s, "kernel_info"), r.ruleEv("kernel-cmdline",
			"Kernel command-line options that disable CPU and kernel protections", "https://docs.kernel.org/admin-guide/kernel-parameters.html")},
	})
}

type sysctlRule struct {
	min   int
	exact bool
	why   string
}

// sysctlBaseline is a conservative subset of the Kernel Self Protection
// Project's recommended settings, chosen to be safe on servers and hypervisors.
var sysctlBaseline = map[string]sysctlRule{
	"kernel.kptr_restrict":             {1, false, "hides kernel addresses from unprivileged users"},
	"kernel.dmesg_restrict":            {1, false, "hides the kernel log from unprivileged users"},
	"kernel.unprivileged_bpf_disabled": {1, false, "stops unprivileged users loading BPF programs"},
	"kernel.yama.ptrace_scope":         {1, false, "stops processes attaching to other processes they did not start"},
	"kernel.randomize_va_space":        {2, true, "full address-space randomization"},
	"fs.protected_symlinks":            {1, false, "blocks symlink attacks in shared folders"},
	"fs.protected_hardlinks":           {1, false, "blocks hardlink attacks"},
	"fs.protected_fifos":               {1, false, "blocks FIFO attacks in shared folders"},
	"fs.protected_regular":             {1, false, "blocks file attacks in shared folders"},
	"fs.suid_dumpable":                 {0, true, "keeps setuid programs from writing core dumps"},
	"net.core.bpf_jit_harden":          {1, false, "hardens the BPF just-in-time compiler"},
	"kernel.perf_event_paranoid":       {2, false, "limits unprivileged access to performance events"},
	"net.ipv4.tcp_syncookies":          {1, false, "resists SYN flood attacks"}, // 2 is always on, the stronger setting
}

func (r *run) kernelSysctl(h charter.Host, s *snapshot.Snapshot) {
	rows := s.Rows("sysctl")
	if len(rows) == 0 {
		return
	}
	var bad []string
	names := make([]string, 0, len(rows))
	vals := map[string]string{}
	for _, row := range rows {
		vals[row["name"]] = row["current_value"]
		names = append(names, row["name"])
	}
	sort.Strings(names)
	for _, n := range names {
		rule, ok := sysctlBaseline[n]
		if !ok {
			continue
		}
		val, err := strconv.Atoi(strings.TrimSpace(vals[n]))
		if err != nil {
			continue // not present on this kernel
		}
		if (rule.exact && val != rule.min) || (!rule.exact && val < rule.min) {
			want := fmt.Sprintf(">= %d", rule.min)
			if rule.exact {
				want = strconv.Itoa(rule.min)
			}
			bad = append(bad, fmt.Sprintf("%s = %d (recommended %s: %s)", n, val, want, rule.why))
		}
	}
	if len(bad) == 0 {
		r.check(h.Name, "kernel hardening settings", "pass", "matches the baseline")
		return
	}
	r.check(h.Name, "kernel hardening settings", "fail", fmt.Sprintf("%d settings below the baseline", len(bad)))
	r.add(Finding{
		Key: "kernel/" + h.Name + "/sysctl", Host: h.Name, Category: "kernel", Severity: bump("low", h.Criticality, "medium"),
		Title:          fmt.Sprintf("%s has %s weaker than recommended", h.Name, plural(len(bad), "kernel hardening setting", "kernel hardening settings")),
		Detail:         "These settings make it harder for an attacker who already runs code on the host to attack the kernel:\n- " + strings.Join(bad, "\n- "),
		Recommendation: "Add the recommended values to a file such as /etc/sysctl.d/90-hardening.conf and run `sysctl --system`. Test on a quiet day: rare tools (some debuggers and profilers) need the looser settings.",
		Evidence: []string{r.snapEv(s, "sysctl"), r.ruleEv("sysctl-baseline",
			"A conservative subset of the Kernel Self Protection Project's recommended settings", "https://kspp.github.io/Recommended_Settings")},
	})
}

// keyFiles checks owners and permissions of private keys and password hashes.
// Only metadata is collected; the files are never opened.
func (r *run) keyFiles(h charter.Host, s *snapshot.Snapshot) {
	rows := s.Rows("key_files")
	if !s.Has("key_files") {
		return
	}
	var bad []string
	checked := 0
	for _, row := range rows {
		p, mode, typ := row["path"], row["mode"], row["type"]
		m, err := strconv.ParseUint(strings.TrimSpace(mode), 8, 32)
		if err != nil {
			continue
		}
		uid := row["uid"]
		checked++
		switch {
		case typ == "directory" && p == "/etc/wireguard":
			if m&0o077 != 0 {
				bad = append(bad, fmt.Sprintf("%s is mode %s; WireGuard configuration holds private keys, use 0700", p, mode))
			}
		case typ != "regular":
			continue
		case p == "/etc/shadow" || p == "/etc/gshadow":
			if m&0o007 != 0 || uid != "0" {
				bad = append(bad, fmt.Sprintf("%s is mode %s owner uid %s; password hashes must not be readable by everyone", p, mode, uid))
			}
		case strings.HasPrefix(p, "/root/.ssh/"):
			base := p[len("/root/.ssh/"):]
			if strings.HasSuffix(base, ".pub") || base == "known_hosts" || base == "known_hosts.old" || base == "config" {
				continue
			}
			if base == "authorized_keys" || base == "authorized_keys2" {
				if m&0o022 != 0 {
					bad = append(bad, fmt.Sprintf("%s is mode %s; others could add their own key", p, mode))
				}
				continue
			}
			if m&0o077 != 0 || uid != "0" {
				bad = append(bad, fmt.Sprintf("%s is mode %s owner uid %s; private keys should be 0600 and owned by root", p, mode, uid))
			}
		default: // SSH host keys, WireGuard files, Tailscale state
			if m&0o077 != 0 || uid != "0" {
				bad = append(bad, fmt.Sprintf("%s is mode %s owner uid %s; it holds a private key and should be 0600 and owned by root", p, mode, uid))
			}
		}
	}
	if len(bad) == 0 {
		r.check(h.Name, "key file permissions", "pass", fmt.Sprintf("%d files checked (metadata only)", checked))
		return
	}
	r.check(h.Name, "key file permissions", "fail", fmt.Sprintf("%d of %d files too open", len(bad), checked))
	ev := []string{r.snapEv(s, "key_files"), r.ruleEv("key-file-permissions",
		"Private keys (SSH host keys, WireGuard, Tailscale state) must be readable only by root; password hashes must not be world-readable",
		"https://man.openbsd.org/sshd.8")}
	if len(r.in.Charter.JewelsFor(h.Name, "key-files")) > 0 {
		ev = append(ev, "charter:crown-jewels")
	}
	r.add(Finding{
		Key: "keys/" + h.Name, Host: h.Name, Category: "key-files", Severity: bump("high", h.Criticality, "high"),
		Title:          fmt.Sprintf("%s on %s %s readable by more than root", plural(len(bad), "secret file", "secret files"), h.Name, map[bool]string{true: "is", false: "are"}[len(bad) == 1]),
		Detail:         "The agent checked owners and permissions only; it did not open these files.\n- " + strings.Join(bad, "\n- "),
		Recommendation: "Tighten them, for example `chmod 600 FILE` and `chown root:root FILE`. If a private key may have been read by someone else, replace it (new SSH host keys, a new WireGuard key pair, or re-authenticate Tailscale).",
		Evidence:       ev,
	})
}

func (r *run) linuxEncryption(h charter.Host, s *snapshot.Snapshot) {
	for _, j := range r.in.Charter.JewelsFor(h.Name, "encrypted-volume") {
		var row map[string]string
		for _, d := range s.Rows("disk_encryption") {
			if d["name"] == j.Target || d["uuid"] == j.Target {
				row = d
			}
		}
		ev := []string{r.snapEv(s, "disk_encryption"), "charter:crown-jewels"}
		switch {
		case row == nil:
			r.check(h.Name, "encryption: "+j.ID, "skip", j.Target+" not found")
			r.add(Finding{
				Key: "encryption/" + h.Name + "/" + j.ID, Host: h.Name, Category: "encryption", Severity: "low",
				Title:          "Could not find " + j.Target + " on " + h.Name + " to confirm it is encrypted",
				Detail:         "The charter lists " + j.Target + " (" + j.ID + ") as an encrypted volume, but the disk list from " + h.Name + " has no device by that name or UUID.",
				Recommendation: "Check the target in the charter's Crown jewels table.",
				Evidence:       ev,
			})
		case row["encrypted"] != "1":
			r.check(h.Name, "encryption: "+j.ID, "fail", "not encrypted")
			r.add(Finding{
				Key: "encryption/" + h.Name + "/" + j.ID, Host: h.Name, Category: "encryption", Severity: bump("high", h.Criticality, "critical"),
				Title:          j.Target + " on " + h.Name + " is not encrypted",
				Detail:         "The charter says " + j.ID + " (" + j.Target + ") must be encrypted, but " + h.Name + " reports it as " + strconvQuote(row["encryption_status"]) + ".",
				Recommendation: "Move the data to a LUKS-encrypted volume, or correct the charter if this volume is not meant to be encrypted.",
				Evidence:       ev,
			})
		default:
			r.check(h.Name, "encryption: "+j.ID, "pass", "encrypted ("+row["type"]+")")
		}
	}
}

func (r *run) linuxTunnels(h charter.Host, s *snapshot.Snapshot) {
	for _, j := range r.in.Charter.JewelsFor(h.Name, "tunnel") {
		var row map[string]string
		for _, u := range s.Rows("services") {
			if strings.EqualFold(u["id"], j.Target) {
				row = u
			}
		}
		r.tunnelResult(h, s, j, row != nil, row != nil && row["active_state"] == "active", row["active_state"])
	}
}

func (r *run) tunnelResult(h charter.Host, s *snapshot.Snapshot, j charter.Jewel, found, running bool, state string) {
	ev := []string{r.snapEv(s, "services"), "charter:crown-jewels"}
	switch {
	case running:
		r.check(h.Name, "tunnel: "+j.ID, "pass", j.Target+" running")
	case !found:
		r.check(h.Name, "tunnel: "+j.ID, "fail", j.Target+" not found")
		r.add(Finding{
			Key: "tunnel/" + h.Name + "/" + j.ID, Host: h.Name, Category: "tunnel", Severity: "medium",
			Title:          "Tunnel service " + j.Target + " was not found on " + h.Name,
			Detail:         "The charter lists " + j.Target + " as a tunnel to guard on " + h.Name + ", but no service by that name is installed.",
			Recommendation: "Check the service name in the charter, or reinstall the tunnel software if it was removed without your knowledge.",
			Evidence:       ev,
		})
	default:
		r.check(h.Name, "tunnel: "+j.ID, "fail", j.Target+" is "+state)
		r.add(Finding{
			Key: "tunnel/" + h.Name + "/" + j.ID, Host: h.Name, Category: "tunnel", Severity: "medium",
			Title:          "Tunnel " + j.Target + " on " + h.Name + " is not running",
			Detail:         "The charter lists " + j.Target + " as a tunnel to guard. Its state was " + strconvQuote(strings.ToLower(state)) + " when the snapshot was taken.",
			Recommendation: "Start it and check why it stopped (on Linux: `systemctl status " + j.Target + "` and `journalctl -u " + j.Target + "`).",
			Evidence:       ev,
		})
	}
}

func (r *run) containers(h charter.Host, s *snapshot.Snapshot) {
	var priv []string
	for _, c := range s.Rows("docker_containers") {
		if c["privileged"] == "1" && strings.EqualFold(c["state"], "running") {
			priv = append(priv, c["name"]+" ("+c["image"]+")")
		}
	}
	if len(priv) == 0 {
		return
	}
	r.add(Finding{
		Key: "containers/" + h.Name + "/privileged", Host: h.Name, Category: "containers", Severity: bump("medium", h.Criticality, "high"),
		Title:          fmt.Sprintf("%s on %s %s privileged", plural(len(priv), "container", "containers"), h.Name, map[bool]string{true: "runs", false: "run"}[len(priv) == 1]),
		Detail:         "A privileged container can reach the host's devices and kernel interfaces; if it is compromised, the host is too:\n- " + strings.Join(priv, "\n- "),
		Recommendation: "Remove --privileged and grant only the specific capabilities or devices the container needs.",
		Evidence:       []string{r.snapEv(s, "docker_containers")},
	})
}

var _ = feeds.OSVRecord{}

// debInstalled says whether a deb_packages row is installed: its dpkg state
// (the third word, as in "install ok installed") is installed. A package
// removed with its settings kept ("deinstall ok config-files", rc) or half
// installed is not. An empty state, from an older reading, counts as installed.
func debInstalled(status string) bool {
	if status == "" {
		return true
	}
	w := strings.Fields(status)
	return len(w) == 3 && w[2] == "installed"
}
