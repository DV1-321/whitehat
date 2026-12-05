package assess

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

const checkAutoUpdates = "automatic updates"

// updatesSilentDays is how long automatic updates may be silent before
// "switched on" is no longer believed.
const updatesSilentDays = 14

// windowsAutoUpdates says whether a policy switches Windows' automatic
// updates off: NoAutoUpdate is 1, or AUOptions is 1, under
// HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU. No value there
// means no such policy, which is Windows' default and passes.
//
// It is a different question from the two next to it. Whether an update is
// missing is the Windows updates check. Whether the updates Windows was
// offered are installed is the control "windows-updates" (internal/remediate),
// which asks Windows what its own last search found; with automatic updates
// off Windows searches seldom, so "nothing offered" there says less, and the
// finding here says so. A pause is read by the Windows updates check and is
// not judged here.
//
// What it does not prove: that updates arrive. A computer without the policy
// can still be paused, metered or pointed at an update server that offers
// nothing.
func (r *run) windowsAutoUpdates(h charter.Host, s *snapshot.Snapshot) {
	const name = checkAutoUpdates
	if !r.hardReady(h, s, name) {
		return
	}
	t, ok := s.Tables["windows_update_policy"]
	switch {
	case !ok:
		r.check(h.Name, name, "skip", "not checked: this inventory is from a collector that does not read the Windows Update policy; collect again")
		return
	case t.Error != "":
		r.check(h.Name, name, "skip", "not checked: the Windows Update policy could not be read")
		return
	}
	var off []string
	for _, row := range t.Rows {
		n, v := row["name"], strings.TrimSpace(row["data"])
		if n != "NoAutoUpdate" && n != "AUOptions" {
			continue
		}
		if _, err := strconv.Atoi(v); err != nil {
			r.check(h.Name, name, "skip", "not checked: the policy value "+n+" is not a number whitehat knows")
			return
		}
		if v == "1" {
			off = append(off, n+" is 1")
		}
	}
	if len(off) == 0 {
		note := "no policy switches automatic updates off"
		if until, paused := updatesPausedUntil(s); paused {
			note += "; Windows Update is paused until " + until.Format("2006-01-02") + ", which the Windows updates check reports when an update is missing"
		}
		r.check(h.Name, name, "pass", note)
		return
	}
	r.check(h.Name, name, "fail", "a policy switches automatic updates off ("+strings.Join(off, ", ")+")")
	detail := "A policy on " + h.Name + " switches Windows' automatic updates off: " + strings.Join(off, ", ") + " under HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU. " +
		"Windows then neither looks for updates nor installs them by itself; they arrive only when somebody opens Windows Update and asks. " +
		"whitehat reports a missing update when an inventory is taken, but between inventories nothing closes the gap. " +
		"It also weakens whitehat's own check of the updates Windows was offered (windows-updates): that check asks Windows what its last search found, and a Windows that does not search has little to say."
	if strings.EqualFold(s.First("security_center")["autoupdate"], "Poor") {
		detail += " Windows Security says the same from its side (automatic updates: Poor), which the Windows Security finding lists."
	}
	r.harden("U2", Finding{
		Key: "updates/" + h.Name + "/automatic-off", Host: h.Name, Category: "updates", Severity: "low",
		Title:  "A policy switches automatic updates off on " + h.Name,
		Detail: detail,
		Recommendation: "If you did not set this, find what did: a tuning or \"privacy\" tool, or a Group Policy (gpedit.msc, Computer Configuration, Administrative Templates, Windows Components, Windows Update, \"Configure Automatic Updates\"). Set that policy to Not Configured, " +
			"or remove the two values in an elevated PowerShell: `Remove-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -Name NoAutoUpdate, AUOptions -ErrorAction SilentlyContinue`. If you update this computer by hand on purpose, say you expect this.",
		Evidence:  []string{r.snapEv(s, "windows_update_policy")},
		Substance: []string{"a policy switches automatic updates off on " + h.Name},
	})
}

// aptUnattended reads what the collector wrote about apt.conf.d: the value
// apt ends up with for APT::Periodic::Unattended-Upgrade ("" when no file
// sets it), or why it is not known. apt reads the files in name order and a
// later value replaces an earlier one.
func aptUnattended(s *snapshot.Snapshot) (value, file, why string) {
	t, ok := s.Tables["apt_periodic"]
	switch {
	case !ok:
		return "", "", "this inventory is from a collector that does not read /etc/apt/apt.conf.d; collect again"
	case t.Error != "":
		return "", "", "/etc/apt/apt.conf.d could not be read"
	}
	rows := bySeq(t.Rows)
	if why := configProblem(rows); why != "" {
		return "", "", why
	}
	for _, row := range rows {
		switch row["keyword"] {
		case "directive":
			return "", "", row["file"] + " pulls in another file or empties a setting (#include, #clear), which whitehat does not follow"
		case "apt::periodic::unattended-upgrade":
			value, file = row["value"], row["file"]
		}
	}
	if value == "other" {
		return "", "", file + " gives APT::Periodic::Unattended-Upgrade a value whitehat does not know"
	}
	return value, file, ""
}

// linuxAutoUpdates says whether a Linux host installs security updates by
// itself, and on Debian and Ubuntu whether that has run lately: the package
// unattended-upgrades is installed, its timer runs, apt is told to use it,
// and its log was written in the last 14 days. Of the log only the time it
// was last written is read. On a system with RPM packages it reads the
// dnf-automatic timers.
//
// What it does not prove: that an update was installed. A run that found
// nothing, or failed, writes the log too. On an RPM system the timer running
// does not say whether it installs or only downloads (apply_updates in
// /etc/dnf/automatic.conf, which whitehat does not read).
func (r *run) linuxAutoUpdates(h charter.Host, s *snapshot.Snapshot) {
	const name = checkAutoUpdates
	switch {
	case r.isProxmox(h):
		r.check(h.Name, name, "skip", "not judged: Proxmox VE advises against unattended upgrades of its own packages; the pending-updates check covers this host")
		return
	case inContainer(h, s):
		r.check(h.Name, name, "skip", "not judged: this is a container; it is updated by replacing its image")
		return
	}
	if !r.hardReady(h, s, name) {
		return
	}
	if !s.Has("update_timers") {
		r.check(h.Name, name, "skip", "not checked: this inventory is from a collector that does not read the update timers; collect again")
		return
	}
	running := func(id string) bool {
		for _, u := range s.Rows("update_timers") {
			if u["id"] == id && strings.EqualFold(u["active_state"], "active") {
				return true
			}
		}
		return false
	}
	var bad, unknown []string
	var ev []string
	pass, rec := "", ""
	switch {
	case len(s.Rows("deb_packages")) > 0:
		ev = []string{r.snapEv(s, "deb_packages"), r.snapEv(s, "update_timers")}
		rec = "On " + h.Name + ": `sudo apt install unattended-upgrades`, then `sudo dpkg-reconfigure -plow unattended-upgrades` and answer yes; that writes /etc/apt/apt.conf.d/20auto-upgrades. " +
			"`systemctl status apt-daily-upgrade.timer` shows the timer, and /var/log/unattended-upgrades/unattended-upgrades.log what the last run did."
		installed := false
		for _, p := range s.Rows("deb_packages") {
			installed = installed || p["name"] == "unattended-upgrades" && (p["status"] == "" || strings.Contains(p["status"], "installed"))
		}
		if !installed {
			bad = append(bad, "the package unattended-upgrades is not installed")
			break
		}
		if !running("apt-daily-upgrade.timer") {
			bad = append(bad, "the timer apt-daily-upgrade.timer is not running")
		}
		value, file, why := aptUnattended(s)
		if _, has := s.Tables["apt_periodic"]; has {
			ev = append(ev, r.snapEv(s, "apt_periodic"))
		}
		switch {
		case why != "":
			unknown = append(unknown, why)
		case value == "":
			bad = append(bad, "no file in /etc/apt/apt.conf.d sets APT::Periodic::Unattended-Upgrade, so apt does not run it")
		case value == "0":
			bad = append(bad, file+" sets APT::Periodic::Unattended-Upgrade to 0, which switches it off")
		}
		if len(bad) > 0 {
			break
		}
		// Switched on. Has it run?
		if !s.Has("update_log") {
			unknown = append(unknown, "this inventory does not say when automatic updates last ran")
			break
		}
		ev = append(ev, r.snapEv(s, "update_log"))
		written := time.Time{}
		for _, row := range s.Rows("update_log") {
			if sec, err := strconv.ParseInt(row["mtime"], 10, 64); err == nil && sec > 0 {
				written = time.Unix(sec, 0).UTC()
			}
		}
		days := int(s.CollectedAt.Sub(written).Hours() / 24)
		switch {
		case written.IsZero():
			unknown = append(unknown, "automatic updates are switched on, but their log (/var/log/unattended-upgrades/unattended-upgrades.log) was not found, so when they last ran is not known")
		case written.After(s.CollectedAt.Add(24 * time.Hour)):
			unknown = append(unknown, "the log of automatic updates is dated after the inventory, so when they last ran is not known")
		case days > updatesSilentDays:
			bad = append(bad, fmt.Sprintf("automatic updates are switched on, but their log was last written on %s, %d days before this inventory; they have stopped running", written.Format("2006-01-02"), days))
		default:
			pass = "unattended-upgrades is installed, its timer runs, apt is told to use it (" + file + "), and its log was last written on " + written.Format("2006-01-02")
		}
	case len(s.Rows("rpm_packages")) > 0:
		ev = []string{r.snapEv(s, "rpm_packages"), r.snapEv(s, "update_timers")}
		rec = "On " + h.Name + ": `sudo dnf install dnf-automatic`, set `apply_updates = yes` and `upgrade_type = security` in /etc/dnf/automatic.conf, then `sudo systemctl enable --now dnf-automatic.timer`."
		switch {
		case running("dnf-automatic-install.timer"):
			pass = "the timer dnf-automatic-install.timer runs"
		case running("dnf-automatic.timer"), running("dnf5-automatic.timer"):
			pass = "a dnf-automatic timer runs; whether it installs updates or only downloads them (apply_updates in /etc/dnf/automatic.conf) is not read"
		default:
			bad = append(bad, "no dnf-automatic timer is running")
		}
	default:
		r.check(h.Name, name, "skip", "not checked: "+h.Name+" reported neither Debian nor RPM packages, and automatic updates are read for those two only")
		return
	}
	switch {
	case len(bad) > 0:
		r.check(h.Name, name, "fail", strings.Join(bad, "; "))
		r.harden("U3", Finding{
			Key: "updates/" + h.Name + "/automatic", Host: h.Name, Category: "updates", Severity: "low",
			Title: h.Name + " does not install security updates by itself",
			Detail: "On " + h.Name + ": " + strings.Join(bad, "; ") + ". whitehat reports a missing update when an inventory is taken; automatic updates close the gap between inventories, which is what a network without somebody to patch it needs most. " +
				"A weakness that already has an update is the one attackers use most.",
			Recommendation: rec + " If you update this host by hand on purpose, say you expect this.",
			Evidence:       ev,
			Substance:      []string{h.Name + " does not install security updates by itself"},
		})
	case len(unknown) > 0:
		r.check(h.Name, name, "skip", "not checked: "+unknown[0])
	default:
		r.check(h.Name, name, "pass", pass)
	}
}
