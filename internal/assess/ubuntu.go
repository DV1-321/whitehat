package assess

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/debver"
	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
)

// ubuntuPackages compares an Ubuntu host's packages, and the kernel it runs,
// with Ubuntu's own security notices (feeds.USN). A notice says which
// installed packages are too old, so whatever matches has a fix. What
// Canonical has not fixed yet is not in them, and the check says so.
//
// Some fixes come only with Ubuntu Pro. On a host that has it they count like
// any other; elsewhere apt does not offer them, so they get a finding of
// their own that says how to get them.
func (r *run) ubuntuPackages(h charter.Host, s *snapshot.Snapshot, v *HostView, eco string) {
	version := strings.TrimPrefix(eco, "Ubuntu:")
	release := feeds.UbuntuName(version)
	skip := func(why, do string) {
		r.check(h.Name, "package advisories", "skip", why)
		r.cover(fmt.Sprintf("The programs on %s were not compared with Ubuntu's security notices: %s", h.Name, do))
	}
	if release == "" {
		skip("whitehat does not know Ubuntu "+version, "this whitehat does not know Ubuntu "+version+" yet. A newer whitehat may.")
		return
	}
	if _, ok := r.in.Feeds.USNFiles[release]; !ok {
		skip("Ubuntu's notices for "+version+" are not downloaded", "they are not downloaded yet. whitehat fetches them with the threat data, once a day; `whitehat feeds update` does it now.")
		return
	}
	notices, err := r.in.Feeds.UbuntuNotices(r.ctx, release)
	if err != nil {
		skip(err.Error(), "the downloaded file could not be read. `whitehat feeds update` fetches it again.")
		return
	}

	// The oldest version of each package decides (one can be installed for
	// two architectures).
	installed := map[string]map[string]string{}
	pro := false
	var kernels []string // the releases of the installed kernels
	for _, p := range s.Rows("deb_packages") {
		if !debInstalled(p["status"]) {
			continue
		}
		pro = pro || strings.Contains(p["version"], "esm")
		if cur, ok := installed[p["name"]]; !ok || debver.Compare(p["version"], cur["version"]) < 0 {
			installed[p["name"]] = p
		}
		if m := kernelPkgRe.FindStringSubmatch(p["name"]); m != nil {
			kernels = append(kernels, m[1])
		}
	}
	for _, p := range s.Rows("apt_pending") {
		pro = pro || strings.Contains(strings.ToLower(p["origin"]), "esm") // apt offers them only with Pro
	}

	feed := feeds.USNSource(release).Key
	m := &pkgMatches{r: r, host: h.Name, eco: eco, feed: feed, byPkg: map[string]*pkgVuln{}}
	onlyPro := &pkgMatches{r: r, host: h.Name, eco: eco, feed: feed, byPkg: map[string]*pkgVuln{}}
	restart := false
	free := ubuntuFreeUntil(version)
	for _, n := range notices {
		// A compiler and its cross build both make some packages, and the
		// notice then names such a package twice. The lower version decides:
		// each build's own fixed version is at or above it, each older one below.
		fixed := map[string]string{}
		for _, f := range n.Fixes {
			for _, name := range f.Packages {
				if installed[name] == nil {
					continue
				}
				if cur, ok := fixed[name]; !ok || debver.Compare(f.Fixed, cur) < 0 {
					fixed[name] = f.Fixed
				}
			}
		}
		for _, f := range n.Fixes {
			if f.Running != nil {
				switch kernelState(v.Kernel, kernels, f) {
				case "old":
					to := m
					if !pro && !free.IsZero() && n.Issued.After(free) {
						to = onlyPro // see feeds.USN.Issued
					}
					to.add(f.Kernel, bare(feeds.KernelVersion(v.Kernel)), bare(f.Fixed), n.Severity, n.ID, n.Title, n.CVEs)
				case "restart":
					restart = true
				}
				continue
			}
			to := m
			if f.Pro && !pro {
				to = onlyPro
			}
			// The packages of one source are one program to a person.
			seen := map[string]bool{}
			for _, name := range f.Packages {
				p, ok := installed[name]
				if !ok || f.Fixed != fixed[name] || debver.Compare(p["version"], f.Fixed) >= 0 || seen[sourceName(p)] {
					continue
				}
				seen[sourceName(p)] = true
				to.add(sourceName(p), p["version"], f.Fixed, n.Severity, n.ID, n.Title, n.CVEs)
			}
		}
	}

	status := r.packageFindings(h, s, v, m)
	note := fmt.Sprintf("%d packages checked against %d Ubuntu security notices for %s: %d with fixes available", len(installed), len(notices), version, v.VulnFixable)
	if n := len(onlyPro.byPkg); n > 0 {
		r.proFinding(h, s, onlyPro, version)
		note += fmt.Sprintf(", %d whose fix comes only with Ubuntu Pro", n)
		status = "fail"
	}
	if restart {
		note += "; the running kernel's fixes are installed and wait for a restart"
	}
	r.check(h.Name, "package advisories", status, note)
	r.cover("Ubuntu's security notices list what Ubuntu has fixed. A weakness in a program on " + h.Name + " that Ubuntu has not fixed yet is not in them.")
}

// ubuntuFeeds are the files of notices that the hosts of this run are compared
// with. whitehat downloads those of every release, and the report lists, and
// says how old they are, only for these.
func (r *run) ubuntuFeeds() map[string]bool { return UbuntuFeeds(r.in.Snapshots) }

// UbuntuFeeds are the files of notices (by their key) for the releases of
// Ubuntu that these hosts run.
func UbuntuFeeds(snaps map[string]*snapshot.Snapshot) map[string]bool {
	out := map[string]bool{}
	for _, s := range snaps {
		if version, ok := strings.CutPrefix(distro(s), "Ubuntu:"); ok {
			out[feeds.USNSource(feeds.UbuntuName(version)).Key] = true
		}
	}
	return out
}

// kernelState says how the running kernel stands to one fix: "old" when it
// lacks it, "restart" when a kernel that has it is installed and only not
// running yet (kernelReboot raises that), and "" when the fix is not about it.
// A computer without an installed kernel, such as a container, runs another
// one's, which is not its own to update.
func kernelState(running string, installed []string, f feeds.USNFix) string {
	at := feeds.KernelVersion(running)
	if at == "" || !f.Running.MatchString(running) || debver.Compare(at, f.Fixed) >= 0 {
		return ""
	}
	state := ""
	for _, k := range installed {
		kv := feeds.KernelVersion(k)
		if kv == "" || !f.Running.MatchString(k) {
			continue
		}
		if debver.Compare(kv, f.Fixed) >= 0 {
			return "restart"
		}
		state = "old"
	}
	return state
}

// bare is a version without the epoch 0 that kernels are compared with.
func bare(v string) string { return strings.TrimPrefix(v, "0:") }

// proFinding is about the programs whose fixed version comes only with Ubuntu
// Pro, on a host that does not have it.
func (r *run) proFinding(h charter.Host, s *snapshot.Snapshot, m *pkgMatches, version string) {
	list := m.list()
	ev := []string{r.snapEv(s, "deb_packages")}
	var lines, cves, kev []string
	facts := map[string]string{}
	for _, pv := range list {
		line := pv.line()
		if len(pv.kev) > 0 {
			line += ", used in real attacks: " + strings.Join(pv.kev, ", ")
		}
		lines = append(lines, line)
		cves, kev = append(cves, pv.cves...), append(kev, pv.kev...)
		facts["pkg_"+pv.name] = pv.version + " -> " + pv.fixed
		for _, id := range pv.records {
			ev = append(ev, m.ev(id, pv.name))
		}
	}
	kev = uniq(sortedCopy(kev))
	for _, c := range kev {
		if id, ok := r.kevEv(c); ok {
			ev = append(ev, id)
		}
	}
	sev, ended, or := "low", "", ""
	if end := ubuntuFreeUntil(version); !end.IsZero() && r.in.Now.After(end) {
		sev = "medium"
		ended = fmt.Sprintf(" Ubuntu %s gets no free security updates any more: they ended in %d.", version, end.Year())
		or = " Or move " + h.Name + " to a newer Ubuntu release, which gets free updates."
	}
	if len(kev) > 0 {
		sev = "high"
	}
	have := "programs on " + h.Name + " have security fixes that come only with Ubuntu Pro"
	if len(list) == 1 {
		have = "program on " + h.Name + " has security fixes that come only with Ubuntu Pro"
	}
	r.add(Finding{
		Key: "packages/" + h.Name + "/pro", Host: h.Name, Category: "package-vulns", Severity: sev,
		Title: fmt.Sprintf("%d %s", len(list), have),
		Detail: "Ubuntu fixed known weaknesses in these programs, but gives the fixed versions only to computers with Ubuntu Pro, so the normal updates do not bring them." + ended +
			" Ubuntu Pro is free for personal use on up to five computers.\n- " + strings.Join(lines, "\n- "),
		Recommendation: "Get a free token at https://ubuntu.com/pro, run `sudo pro attach <token>` on " + h.Name + ", then install the updates (see the debian-security-updates skill)." + or,
		Skill:          "debian-security-updates",
		Evidence:       ev,
		CVEs:           cves,
		KEV:            kev,
		Facts:          facts,
	})
}

// ubuntuFreeUntil is the last day a release can still get free security
// updates: five years after an LTS release (April of an even year), and a month
// more because Canonical ended some in April and some in May; nine months after
// any other (https://documentation.ubuntu.com/security/security-updates/). It
// is the zero time for something that is not a release.
func ubuntuFreeUntil(version string) time.Time {
	y, m, _ := strings.Cut(version, ".")
	year, err1 := strconv.Atoi(y)
	month, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || month < 1 || month > 12 {
		return time.Time{}
	}
	// The day after the month in which it ends.
	from := time.Date(2000+year, time.Month(month)+1, 1, 0, 0, 0, 0, time.UTC)
	if year%2 == 0 && month == 4 {
		return from.AddDate(5, 1, 0).Add(-time.Second)
	}
	return from.AddDate(0, 9, 0).Add(-time.Second)
}
