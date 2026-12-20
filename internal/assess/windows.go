package assess

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/antivirus"
	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
	"whitehat/internal/winver"
)

func windowsHost(s *snapshot.Snapshot) winver.Host {
	o := s.First("os_version")
	reg := map[string]string{}
	for _, row := range s.Rows("windows_build") {
		reg[row["name"]] = row["data"]
	}
	h := winver.Host{Caption: o["name"], DisplayVersion: reg["DisplayVersion"], Arch: o["arch"], InstallationType: reg["InstallationType"]}
	h.Build, _ = strconv.Atoi(firstNonEmpty(o["build"], reg["CurrentBuild"]))
	h.UBR, _ = strconv.Atoi(firstNonEmpty(o["revision"], reg["UBR"]))
	return h
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

type missing struct {
	doc        *feeds.MSRCDoc
	kb, url    string
	fixedBuild string
	cves       []string
	exploited  []string
	critical   int
}

// windowsUpdates compares the host's build with the fixed builds in
// Microsoft's monthly security releases.
func (r *run) windowsUpdates(h charter.Host, s *snapshot.Snapshot, v *HostView) {
	w := windowsHost(s)
	v.WindowsBuild = w.FullBuild()
	product, err := w.Product()
	if err != nil {
		r.check(h.Name, "windows updates", "skip", err.Error())
		r.cover("Windows updates on " + h.Name + " were not checked: " + err.Error() + ".")
		return
	}
	v.Product = product
	docs := r.in.Feeds.MSRC
	if len(docs) == 0 {
		r.check(h.Name, "windows updates", "skip", "Microsoft release data not downloaded")
		r.cover("Windows updates were not checked: run `whitehat feeds update -sources msrc`.")
		return
	}
	hostBuild := w.FullBuild()
	evBase := []string{r.snapEv(s, "os_version")}
	if s.Has("windows_build") {
		evBase = append(evBase, r.snapEv(s, "windows_build"))
	}
	// The reference release is the newest one that lists Windows at all. Early
	// in a month Microsoft's newest document can hold only other products
	// (browser fixes, for example) until Patch Tuesday; judging "is this
	// Windows version still serviced" against such a document would be wrong.
	var newest *feeds.MSRCDoc
	for _, d := range docs {
		if listsWindows(d) {
			newest = d
			break
		}
	}
	if newest == nil {
		r.check(h.Name, "windows updates", "skip", "none of the downloaded Microsoft releases lists Windows")
		r.cover("Windows updates on " + h.Name + " were not checked: none of the downloaded Microsoft releases lists a Windows product. Run `whitehat feeds update -sources msrc`.")
		return
	}
	if newest != docs[0] {
		r.cover(fmt.Sprintf("Microsoft's %s release does not list Windows yet (it usually does after Patch Tuesday), so Windows updates were judged against %s.", docs[0].ID, newest.ID))
	}
	if len(productIDs(newest, product)) == 0 {
		r.check(h.Name, "windows updates", "fail", product+" is not in "+newest.ID)
		r.add(Finding{
			Key: "windows/" + h.Name + "/unlisted", Host: h.Name, Category: "windows-updates", Severity: bump("high", h.Criticality, "critical"),
			Title:          h.Name + "'s Windows version is not in Microsoft's latest security release",
			Detail:         fmt.Sprintf("%s runs %s (build %s). Microsoft's %s release lists no fixes for that product name. The most likely reason is that this Windows version has reached end of servicing and no longer gets security updates.", h.Name, product, hostBuild, newest.ID),
			Recommendation: "Check Settings → Windows Update for a feature update to a supported version and install it.",
			Evidence:       append(evBase, r.msrcDocEv(newest)),
			Facts:          map[string]string{"product": product, "build": hostBuild},
		})
		return
	}
	var miss []missing
	for _, d := range docs {
		ids := productIDs(d, product)
		if len(ids) == 0 {
			continue
		}
		m := missing{doc: d}
		for _, vu := range d.Vulns {
			fb, kb, url := "", "", ""
			for _, f := range vu.Fixes {
				if strings.Contains(strings.ToLower(f.SubType), "hotpatch") || !overlaps(f.ProductIDs, ids) {
					continue
				}
				for _, b := range f.FixedBuilds {
					if winver.SameLine(b, hostBuild) && (fb == "" || winver.CompareBuild(b, fb) < 0) {
						fb, kb, url = b, strings.TrimPrefix(strings.ToUpper(f.KB), "KB"), f.URL
					}
				}
			}
			if fb == "" || winver.CompareBuild(hostBuild, fb) >= 0 {
				continue
			}
			m.cves = append(m.cves, vu.CVE)
			if winver.CompareBuild(fb, m.fixedBuild) > 0 {
				m.fixedBuild, m.kb, m.url = fb, kb, url
			}
			_, inKEV := r.in.Feeds.KEV.Get(vu.CVE)
			if vu.Exploited || inKEV {
				m.exploited = append(m.exploited, vu.CVE)
			}
			if strings.EqualFold(vu.Severity, "Critical") {
				m.critical++
			}
			n := r.note(vu.CVE)
			n.addHost(h.Name)
			n.MSRC = appendMSRC(n.MSRC, MSRCRef{Month: d.ID, Title: vu.Title, Severity: vu.Severity, KB: kb, Exploited: vu.Exploited})
		}
		if len(m.cves) > 0 {
			miss = append(miss, m)
		}
	}
	if len(miss) == 0 {
		r.check(h.Name, "windows updates", "pass", fmt.Sprintf("%s build %s has every fix through %s", product, hostBuild, newest.ID))
		return
	}
	// Cumulative updates include earlier months, so the newest missing one is the action.
	act := miss[0]
	var all, exploited []string
	crit := 0
	ev := append([]string{}, evBase...)
	var months []string
	for _, m := range miss {
		all = append(all, m.cves...)
		exploited = append(exploited, m.exploited...)
		crit += m.critical
		months = append(months, m.doc.ID)
		ev = append(ev, r.feedEv("msrc/"+m.doc.ID, "msrc:"+m.doc.ID+":KB"+m.kb,
			fmt.Sprintf("%s: KB%s brings %s to build %s and fixes %s here", m.doc.ID, m.kb, product, m.fixedBuild, plural(len(m.cves), "CVE", "CVEs"))))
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
	detail := fmt.Sprintf("%s runs %s at build %s. Microsoft's releases for %s fix %s in builds newer than that",
		h.Name, product, hostBuild, strings.Join(months, ", "), plural(len(all), "vulnerability", "vulnerabilities"))
	if crit > 0 {
		detail += fmt.Sprintf(", %d rated Critical", crit)
	}
	detail += "."
	if len(exploited) > 0 {
		detail += fmt.Sprintf(" Already exploited in the wild (marked by Microsoft or listed by CISA): %s.", strings.Join(exploited, ", "))
	}
	rec := fmt.Sprintf("Install the latest cumulative update through Windows Update; afterwards the build should be %s or later (see the windows-cumulative-update skill).", act.fixedBuild)
	facts := map[string]string{"build": hostBuild, "fixed_build": act.fixedBuild, "kb": "KB" + act.kb, "product": product}
	note := fmt.Sprintf("build %s; needs KB%s (build %s or later)", hostBuild, act.kb, act.fixedBuild)
	if until, ok := updatesPausedUntil(s); ok {
		day := until.Format("2006-01-02")
		detail += " Windows Update is paused on " + h.Name + " until " + day + ", which is why the update has not been installed."
		rec = "On " + h.Name + ", open Settings, Windows Update and choose Resume updates. " + rec
		facts["paused_until"] = day
		note += "; Windows Update is paused until " + day
		ev = append(ev, r.snapEv(s, "windows_update_pause"))
	}
	r.check(h.Name, "windows updates", "fail", note)
	r.add(Finding{
		Key: "windows/" + h.Name + "/updates", Host: h.Name, Category: "windows-updates", Severity: bump(sev, h.Criticality, "critical"),
		Title:          fmt.Sprintf("%s is missing Microsoft's %s security update (KB%s)", h.Name, act.doc.ID, act.kb),
		Detail:         detail,
		Recommendation: rec,
		Skill:          "windows-cumulative-update",
		Evidence:       ev,
		CVEs:           all,
		KEV:            kevList,
		Facts:          facts,
	})
}

// updatesPausedUntil reports the date Windows Update is paused until, when the
// snapshot shows a pause that had not ended at collection time. Snapshots from
// older collectors do not have the table and report no pause.
func updatesPausedUntil(s *snapshot.Snapshot) (time.Time, bool) {
	var latest time.Time
	for _, row := range s.Tables["windows_update_pause"].Rows {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(row["data"]))
		if err == nil && t.After(latest) {
			latest = t
		}
	}
	return latest, latest.After(s.CollectedAt)
}

func (r *run) msrcDocEv(d *feeds.MSRCDoc) string {
	return r.feedEv("msrc/"+d.ID, "msrc:"+d.ID, fmt.Sprintf("Microsoft security release %s (%s), %d CVEs", d.ID, d.Title, len(d.Vulns)))
}

func appendMSRC(list []MSRCRef, m MSRCRef) []MSRCRef {
	for _, x := range list {
		if x.Month == m.Month {
			return list
		}
	}
	return append(list, m)
}

// listsWindows reports whether a monthly release names any Windows client or
// server product.
func listsWindows(d *feeds.MSRCDoc) bool {
	for _, name := range d.Products {
		n := strings.ToLower(strings.TrimSpace(name))
		if strings.HasPrefix(n, "windows 1") || strings.HasPrefix(n, "windows server") {
			return true
		}
	}
	return false
}

func productIDs(d *feeds.MSRCDoc, product string) []string {
	var ids []string
	for id, name := range d.Products {
		if strings.EqualFold(strings.TrimSpace(name), product) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func overlaps(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

// uacFromRegistry judges User Account Control from the collected registry
// values. wrong is empty when it is on and asks before elevating. A value
// that is not set counts as Windows' default, which is the safe one.
func uacFromRegistry(s *snapshot.Snapshot) (state, wrong string) {
	reg := map[string]string{}
	for _, row := range s.Rows("uac_settings") {
		reg[row["name"]] = strings.TrimSpace(row["data"])
	}
	switch {
	case reg["EnableLUA"] == "0":
		return "off", "it is switched off (EnableLUA is 0)"
	case reg["ConsentPromptBehaviorAdmin"] == "0":
		return "on, without a prompt", "administrators are elevated without being asked (ConsentPromptBehaviorAdmin is 0)"
	}
	return "on", ""
}

// windowsProtection checks Windows Security Center health and the kernel
// protections recorded in the registry.
func (r *run) windowsProtection(h charter.Host, s *snapshot.Snapshot, v *HostView) {
	if sc := s.Rows("security_center"); len(sc) > 0 {
		row := sc[0]
		type item struct{ col, label, sev string }
		items := []item{
			{"firewall", "Firewall", "high"},
			{"antivirus", "Antivirus", "high"},
			{"user_account_control", "User Account Control", "high"},
			{"autoupdate", "Automatic updates", "medium"},
			{"antispyware", "Antispyware", "low"},
			{"internet_settings", "Internet settings", "low"},
			{"windows_security_center_service", "Security Center service", "medium"},
		}
		var bad []string
		var fixes []Fix
		partial := false // a problem here that no built-in fix speaks for
		avAdvice := ""   // where another antivirus is switched on
		sev := ""
		for _, it := range items {
			val := row[it.col]
			if it.col == "user_account_control" && s.Has("uac_settings") {
				// Security Center answers "Poor" for User Account Control when
				// it is asked from a session without a desktop (a collection
				// started over SSH), whatever the settings are. The settings
				// themselves do not depend on who asks, so they decide.
				state, wrong := uacFromRegistry(s)
				note := it.label + ": " + state + " (from its registry settings)"
				if wrong == "" && val != "" && !strings.EqualFold(val, "Good") {
					note += "; Security Center said " + strconvQuote(val) + ", which it also does when asked from a session without a desktop"
				}
				v.SecurityCenter = append(v.SecurityCenter, note)
				if wrong != "" {
					bad = append(bad, it.label+": "+wrong)
					sev = maxSev(sev, it.sev)
					fixes = append(fixes, Fix{"control", map[bool]string{true: "uac-on", false: "uac-prompt"}[state == "off"]})
				}
				continue
			}
			v.SecurityCenter = append(v.SecurityCenter, it.label+": "+orUnknown(val))
			if val != "" && !strings.EqualFold(val, "Good") {
				bad = append(bad, it.label+" is "+strconvQuote(val))
				sev = maxSev(sev, it.sev)
				switch it.col {
				case "firewall":
					fixes = append(fixes, Fix{"control", "firewall-on"})
				case "antivirus":
					if other := otherAntivirus(s); other != "" {
						// Defender's switch is not this antivirus's.
						partial = true
						avAdvice = "On " + h.Name + ", " + antivirus.Advice(other) + ". If you no longer use " + other + ", uninstall it: Microsoft Defender then takes over again by itself. "
					} else {
						fixes = append(fixes, Fix{"control", "defender-realtime"})
					}
				default:
					partial = true
				}
			}
		}
		if len(bad) == 0 {
			r.check(h.Name, "security center", "pass", "firewall, antivirus, updates and UAC report Good")
		} else {
			r.check(h.Name, "security center", "fail", strings.Join(bad, "; "))
			r.add(Finding{
				Key: "windows/" + h.Name + "/security-center", Host: h.Name, Category: "windows-protection", Severity: bump(sev, h.Criticality, "critical"),
				Title:          "Windows Security reports problems on " + h.Name,
				Detail:         "Windows Security Center reported: " + strings.Join(bad, "; ") + ". \"Good\" is the healthy state for each item.",
				Recommendation: avAdvice + "Open Windows Security on " + h.Name + " and turn the affected protections back on. If another product replaced Microsoft Defender, make sure it is running and registered with Windows Security.",
				Evidence:       []string{r.snapEv(s, "security_center")},
				Fixes:          fixes,
				FixesPartial:   partial && len(fixes) > 0,
			})
		}
	}
	var stale []string
	for _, p := range s.Rows("security_products") {
		if strings.EqualFold(p["type"], "Antivirus") && p["signatures_up_to_date"] == "0" && strings.EqualFold(p["state"], "On") {
			stale = append(stale, p["name"])
		}
	}
	if len(stale) > 0 {
		r.add(Finding{
			Key: "windows/" + h.Name + "/signatures", Host: h.Name, Category: "windows-protection", Severity: "medium",
			Title:          "Antivirus signatures are out of date on " + h.Name,
			Detail:         "These antivirus products report outdated signatures: " + strings.Join(stale, ", ") + ".",
			Recommendation: "Update the signatures (Windows Security → Virus & threat protection → Protection updates) and check why automatic updates stopped.",
			Evidence:       []string{r.snapEv(s, "security_products")},
		})
	}
	reg := map[string]string{}
	for _, row := range s.Rows("kernel_guard") {
		reg[row["name"]] = strings.TrimSpace(row["data"])
	}
	if !s.Has("kernel_guard") {
		return
	}
	describe := func(name, label, onVal string) {
		switch val, ok := reg[name]; {
		case !ok:
			v.KernelGuard = append(v.KernelGuard, label+": not set in the registry (Windows default applies; not confirmed)")
		case val == onVal || (onVal == "1" && val != "0"):
			v.KernelGuard = append(v.KernelGuard, label+": on")
		default:
			v.KernelGuard = append(v.KernelGuard, label+": off ("+name+"="+val+")")
		}
	}
	describe("Enabled", "Memory integrity (HVCI)", "1")
	describe("VulnerableDriverBlocklistEnable", "Vulnerable driver blocklist", "1")
	describe("RunAsPPL", "LSA protection", "1")
	if val, ok := reg["fDenyTSConnections"]; ok {
		v.KernelGuard = append(v.KernelGuard, "Remote Desktop: "+map[bool]string{true: "off", false: "on"}[val == "1"])
	}
	var bad []string
	sev := ""
	if reg["Enabled"] == "0" {
		bad = append(bad, "Memory integrity (hypervisor-protected code integrity) is off; it stops malicious or vulnerable drivers from changing the kernel")
		sev = maxSev(sev, "medium")
	}
	if reg["VulnerableDriverBlocklistEnable"] == "0" {
		bad = append(bad, "The vulnerable driver blocklist is off; attackers load known-vulnerable signed drivers to reach the kernel")
		sev = maxSev(sev, "medium")
	}
	if reg["RunAsPPL"] == "0" {
		bad = append(bad, "LSA protection is off; it keeps credential-stealing tools out of the process that holds logon secrets")
		sev = maxSev(sev, "low")
	}
	if len(bad) == 0 {
		r.check(h.Name, "kernel protections", "pass", "no protection explicitly turned off")
		return
	}
	r.check(h.Name, "kernel protections", "fail", fmt.Sprintf("%d turned off", len(bad)))
	ev := []string{r.snapEv(s, "kernel_guard")}
	if len(r.in.Charter.JewelsFor(h.Name, "kernel")) > 0 {
		ev = append(ev, "charter:crown-jewels")
	}
	r.add(Finding{
		Key: "kernel/" + h.Name + "/windows-guard", Host: h.Name, Category: "kernel", Severity: bump(sev, h.Criticality, "high"),
		Title:          "Kernel protections are turned off on " + h.Name,
		Detail:         "- " + strings.Join(bad, "\n- "),
		Recommendation: "Windows Security → Device security → Core isolation: turn on Memory integrity and the Microsoft Vulnerable Driver Blocklist, then restart. If a driver blocks memory integrity, Windows names it; update or remove that driver first.",
		Evidence:       ev,
	})
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// windowsEncryption checks BitLocker on the volumes the charter lists.
func (r *run) windowsEncryption(h charter.Host, s *snapshot.Snapshot) {
	v := r.res.Hosts[h.Name]
	for _, row := range s.Rows("bitlocker") {
		state := map[string]string{"1": "on", "0": "off"}[row["protection_status"]]
		if state == "" {
			state = "unknown"
		}
		v.Encryption = append(v.Encryption, fmt.Sprintf("%s BitLocker protection %s (%s%% encrypted)", row["drive_letter"], state, row["percentage_encrypted"]))
	}
	for _, j := range r.in.Charter.JewelsFor(h.Name, "encrypted-volume") {
		target := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(j.Target), `\`))
		ev := []string{"charter:crown-jewels"}
		if !s.Has("bitlocker") {
			r.check(h.Name, "encryption: "+j.ID, "skip", "BitLocker state was not collected (needs an elevated prompt)")
			r.cover("BitLocker state on " + h.Name + " was not collected; run the collector from an elevated (administrator) prompt.")
			continue
		}
		ev = append(ev, r.snapEv(s, "bitlocker"))
		var row map[string]string
		for _, b := range s.Rows("bitlocker") {
			if strings.EqualFold(b["drive_letter"], target) {
				row = b
			}
		}
		switch {
		case row == nil:
			r.check(h.Name, "encryption: "+j.ID, "skip", target+" not mounted")
			r.add(Finding{
				Key: "encryption/" + h.Name + "/" + j.ID, Host: h.Name, Category: "encryption", Severity: "low",
				Title:          target + " was not mounted on " + h.Name + ", so its encryption was not checked",
				Detail:         "The charter lists " + target + " (" + j.ID + ": " + j.Why + ") as an encrypted volume, but no volume with that drive letter existed when the snapshot was taken.",
				Recommendation: "Mount it and collect again, or correct the drive letter in the charter's Crown jewels table.",
				Evidence:       ev,
			})
		case row["protection_status"] != "1":
			r.check(h.Name, "encryption: "+j.ID, "fail", "BitLocker protection off")
			r.add(Finding{
				Key: "encryption/" + h.Name + "/" + j.ID, Host: h.Name, Category: "encryption", Severity: bump("high", h.Criticality, "critical"),
				Title:          "BitLocker protection is off on " + target + " (" + j.ID + ")",
				Detail:         fmt.Sprintf("The charter says %s must stay encrypted. BitLocker reports protection status %s and %s%% encrypted. With protection off or suspended, anyone with the disk or the VHDX file can read it.", target, strconvQuote(row["protection_status"]), row["percentage_encrypted"]),
				Recommendation: "Turn BitLocker on (or resume protection) for " + target + ": `manage-bde -status " + target + "` shows the state; `manage-bde -protectors -enable " + target + "` resumes suspended protection.",
				Evidence:       ev,
				Facts:          map[string]string{"volume": target},
			})
		default:
			r.check(h.Name, "encryption: "+j.ID, "pass", "BitLocker protection on, "+row["percentage_encrypted"]+"% encrypted")
		}
	}
}

func (r *run) windowsTunnels(h charter.Host, s *snapshot.Snapshot) {
	for _, j := range r.in.Charter.JewelsFor(h.Name, "tunnel") {
		var row map[string]string
		for _, sv := range s.Rows("services") {
			if strings.EqualFold(sv["name"], j.Target) || strings.EqualFold(sv["display_name"], j.Target) {
				row = sv
			}
		}
		r.tunnelResult(h, s, j, row != nil, row != nil && strings.EqualFold(row["status"], "RUNNING"), row["status"])
	}
}
