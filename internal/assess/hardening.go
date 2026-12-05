package assess

import (
	"sort"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// The hardening checks: a short list of settings for SSH, the host firewall,
// disk encryption and automatic updates, each pointing at a published rule.
//
// What every one of them keeps to:
//   - three answers: pass, fail, or "not checked, because ...". A table the
//     host did not send, a value whitehat does not know, a file that could not
//     be read, an inventory taken without administrator rights or one older
//     than the charter allows gives "not checked", never a pass;
//   - report only: none names a fix, and none changes a host;
//   - a finding goes through harden, which adds the rule it rests on.
//
// What none of them proves: each reads what the host says about itself. A
// host that was taken over can say anything.

// A hardRule is the published rule one check rests on. A check has DISA STIG
// rule IDs, or a named NIST rule, or says on purpose that there is none and
// names the closest one.
type hardRule struct {
	Says    string   // the rule, in whitehat's words
	STIG    []string // DISA STIG rule IDs
	NIST    string   // a named NIST rule, where no STIG has one
	Closest string   // where there is neither: the closest rule
	Built   bool     // whitehat has this check today
}

// stigRelease is the release of each STIG the IDs below were taken from,
// by the first part of the ID. A new release is a change here and in
// hardRules, and nowhere else.
var stigRelease = map[string]string{"UBTU-22": "V2R8", "UBTU-24": "V1R6", "RHEL-09": "V2R10"}

const stigSource = "https://public.cyber.mil/stigs/downloads/"

// hardRules is the one place the rule IDs live. The letters are those of the
// design: S for SSH, F for the firewall, D for disks, U for updates.
var hardRules = map[string]hardRule{
	"S1": {Says: "a password is not enough to sign in over SSH (read from the sign-in log)", STIG: []string{"APPL-15-001150", "UBTU-24-400030", "RHEL-09-255035"}, Built: true},
	"S2": {Says: "by sshd_config a password alone is not enough to sign in, through PasswordAuthentication or through keyboard-interactive sign-in and PAM", STIG: []string{"UBTU-24-400030", "RHEL-09-255035", "APPL-15-001150"}, Built: true},
	"S3": {Says: "root cannot sign in over SSH (PermitRootLogin no)", STIG: []string{"RHEL-09-255045", "APPL-15-001100"}, Built: true},
	"S4": {Says: "sshd_config says PermitEmptyPasswords no and PermitUserEnvironment no", STIG: []string{"UBTU-22-255025", "UBTU-24-300031", "RHEL-09-255040"}, Built: true},
	"S5": {Says: "what the SSH server offers matches what its files say", STIG: []string{"APPL-15-001150", "UBTU-24-400030", "RHEL-09-255035"}, Built: true},
	"F1": {Says: "Windows Firewall is on for the domain, private and public profiles", STIG: []string{"WNFWA-000001", "WNFWA-000002", "WNFWA-000003"}, Built: true},
	"F2": {Says: "incoming connections are blocked unless a rule allows them, on every profile", STIG: []string{"WNFWA-000004", "WNFWA-000012", "WNFWA-000020"}, Built: true},
	"F3": {Says: "a host firewall is installed and running", STIG: []string{"UBTU-22-251015", "UBTU-24-100310", "RHEL-09-251015"}, Built: true},
	"F4": {Says: "the firewall drops incoming traffic unless a rule allows it", STIG: []string{"RHEL-09-251020"}, Built: true},
	"F5": {Says: "the macOS application firewall is on", STIG: []string{"APPL-15-005050"}, Built: true},
	"F6": {Says: "the firewall the host reports agrees with what the network sees", STIG: []string{"WNFWA-000004", "WNFWA-000012", "WNFWA-000020", "RHEL-09-251020"}, Built: true},
	"D1": {Says: "the Windows system drive is protected by BitLocker", STIG: []string{"WN11-00-000030"}, Built: true},
	"D2": {Says: "the Linux root file system is on an encrypted (LUKS) volume", STIG: []string{"UBTU-22-231010", "UBTU-24-600090", "RHEL-09-231190"}, Built: true},
	"D3": {Says: "FileVault is on", STIG: []string{"APPL-15-005020"}, Built: true},
	"U1": {Says: "security updates are installed and the release is still supported", STIG: []string{"WN11-00-000040", "RHEL-09-211010", "RHEL-09-211015"}, Built: true},
	"U2": {Says: "automatic updates are not switched off by policy", Closest: "WN11-00-000040 (the Windows 11 STIG leaves patching to the organisation)", Built: true},
	"U3": {Says: "automatic security updates are on and have run lately", Closest: "RHEL-09-211015", Built: true},
	"U4": {Says: "macOS installs security responses by itself and has checked lately", NIST: "NIST macOS Security Compliance Project, system_settings_critical_update_install_enforce (NIST SP 800-53 SI-2)"},
}

// names says which rule a check rests on, in one line.
func (h hardRule) names() string {
	switch {
	case len(h.STIG) > 0:
		ids := make([]string, len(h.STIG))
		for i, id := range h.STIG {
			ids[i] = id
			if cut := strings.LastIndexByte(id, '-'); cut > 0 && stigRelease[id[:cut]] != "" {
				ids[i] += " (" + stigRelease[id[:cut]] + ")"
			}
		}
		return "DISA STIG " + strings.Join(ids, ", ")
	case h.NIST != "":
		return h.NIST
	case h.Closest != "":
		return "no DISA STIG rule; the closest is " + h.Closest
	}
	return ""
}

// hardRuleEv records the rule of one check as evidence.
func (r *run) hardRuleEv(check string) string {
	rule, ok := hardRules[check]
	if !ok || rule.names() == "" {
		panic("hardening check " + check + " names no rule")
	}
	source := stigSource
	switch {
	case len(rule.STIG) > 0:
	case rule.NIST != "":
		source = "https://github.com/usnistgov/macos_security"
	default:
		source = "whitehat"
	}
	return r.ruleEv("hardening-"+check, check+": "+rule.Says+". "+rule.names(), source)
}

// harden adds a finding of a hardening check. It is the only way one is
// added, so each names its rule and none names a fix.
func (r *run) harden(check string, f Finding) {
	f.Evidence = append(f.Evidence, r.hardRuleEv(check))
	if f.Facts == nil {
		f.Facts = map[string]string{}
	}
	f.Facts["hardening_check"] = check
	f.Fixes = nil
	r.add(f)
}

// hardReady says whether an inventory may be judged at all, and writes "not
// checked" under each of the names when it may not: it was taken without
// administrator rights, so parts are missing and a pass would mean nothing,
// or it is older than the charter allows.
func (r *run) hardReady(h charter.Host, s *snapshot.Snapshot, names ...string) bool {
	why := ""
	for _, w := range s.Warnings {
		if strings.HasPrefix(w, "not-elevated") {
			why = "not checked: this inventory was taken without administrator rights, so parts of it are missing"
		}
	}
	if oldest := time.Duration(r.in.Charter.Rules.MaxSnapshotAgeDays) * 24 * time.Hour; why == "" && r.in.Now.Sub(s.CollectedAt) > oldest {
		why = "not checked: this inventory is older than the charter allows; collect again"
	}
	if why == "" {
		return true
	}
	for _, n := range names {
		r.check(h.Name, n, "skip", why)
	}
	return false
}

func roleWords(h charter.Host) map[string]bool {
	words := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(h.Role), func(c rune) bool { return c < 'a' || c > 'z' }) {
		words[w] = true
	}
	return words
}

// roleSaysServer reads the role the owner wrote for a host in the charter.
// The role is free text, so this is a reading and a narrow one: the word
// "server", "servers" or "hypervisor" stands in it, or the charter gives the
// system as proxmox, which is a server system. A role that also says laptop
// or notebook does not count: a machine that is carried around can be lost,
// whatever it serves.
func roleSaysServer(h charter.Host) bool {
	w := roleWords(h)
	if w["laptop"] || w["notebook"] {
		return false
	}
	return w["server"] || w["servers"] || w["hypervisor"] || h.OS == "proxmox"
}

// isProxmox says whether a host runs Proxmox VE: the charter says so, or its
// package list has Proxmox's own manager.
func (r *run) isProxmox(h charter.Host) bool {
	v := r.res.Hosts[h.Name]
	return h.OS == "proxmox" || v != nil && v.ProxmoxVersion != ""
}

// inContainer says whether a Linux inventory is of a container and not of a
// machine: its root file system is an overlay, as Docker and Kubernetes make
// it, or the charter's role says container, lxc or pod. An LXC container whose
// role does not say so is not recognised.
func inContainer(h charter.Host, s *snapshot.Snapshot) bool {
	for _, m := range s.Rows("root_mount") {
		if m["path"] == "/" && strings.EqualFold(m["type"], "overlay") {
			return true
		}
	}
	w := roleWords(h)
	return w["container"] || w["lxc"] || w["pod"] || h.OS == "kubernetes"
}

// configProblem turns a problem row of one of the collector's config-file
// tables into the reason a check was not made. The words are whitehat's own;
// of the host's there is only the file name.
func configProblem(rows []map[string]string) string {
	for _, row := range rows {
		if row["keyword"] != "problem" {
			continue
		}
		what := map[string]string{
			"missing":         "does not exist",
			"unreadable":      "could not be read (it may be readable by root only)",
			"not-regular":     "is not a plain file (a link, for example), so it was not opened",
			"too-big":         "is larger than whitehat reads",
			"too-many":        "holds more files than whitehat reads",
			"byte-order-mark": "starts with a byte order mark, which sshd takes as a keyword it does not know and refuses, so what the file says is not what a server uses; save it as plain UTF-8 and check with `sudo sshd -t`",
		}[row["value"]]
		if what == "" {
			what = "could not be used"
		}
		return row["file"] + " " + what
	}
	return ""
}

// bySeq puts the rows of a config-file table in the order the collector met
// them, whatever order the file gives them in.
func bySeq(rows []map[string]string) []map[string]string {
	out := append([]map[string]string{}, rows...)
	sort.SliceStable(out, func(i, j int) bool { return atoi(out[i]["seq"]) < atoi(out[j]["seq"]) })
	return out
}

// hardening runs the checks that fit the host's system.
func (r *run) hardening(h charter.Host, s *snapshot.Snapshot) {
	switch s.Platform {
	case "linux":
		r.sshdSettings(h, s)
		r.linuxFirewallDefault(h, s)
		r.linuxRootEncryption(h, s)
		r.linuxAutoUpdates(h, s)
	case "windows":
		r.windowsSystemDrive(h, s)
		r.windowsAutoUpdates(h, s)
	case "darwin":
		r.macFileVault(h, s)
	}
}
