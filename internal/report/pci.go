package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"whitehat/internal/assess"
)

// PCI DSS is the card industry's security standard. Its text belongs to the
// PCI Security Standards Council and is not in this program: what is here is
// the number of a requirement and a few words of whitehat's own about it, so
// that an open finding can point at the place in the standard it touches.
//
// This is a pointer, not an assessment. Whether a requirement applies, and
// whether it is met, is decided against the standard itself.

// PCIVersion is the version of the standard the numbers are from.
const PCIVersion = "4.0.1"

type pciReq struct{ ID, About string }

// pciReqs are the requirements a whitehat check touches, in the standard's
// order. About is whitehat's wording, not the standard's.
var pciReqs = []pciReq{
	{"1.2.5", "only services, protocols and ports with a stated need are allowed"},
	{"1.5.1", "a firewall runs on computers that also join untrusted networks"},
	{"2.2.1", "systems are set up to a hardening standard"},
	{"2.2.4", "only the services and functions that are needed are switched on"},
	{"3.5.1", "stored card numbers cannot be read (disk encryption is one way, within limits)"},
	{"4.2.1", "card data is strongly encrypted when it crosses open networks"},
	{"5.2.1", "protection against malware is in place"},
	{"5.3.1", "the protection against malware is kept up to date"},
	{"5.3.5", "users cannot switch the protection against malware off"},
	{"6.3.1", "weaknesses are found from recognised sources and ranked by risk"},
	{"6.3.3", "security updates are installed in time"},
	{"7.2.2", "access is limited to what a task needs"},
	{"8.2.8", "an idle session locks"},
	{"8.3.2", "stored passwords and keys cannot be read"},
	{"8.3.4", "sign-in locks after repeated failures"},
	{"10.3.2", "logs are protected from being changed"},
	{"10.4.1", "logs are looked through every day"},
	{"11.2.1", "wireless access points, allowed or not, are found"},
	{"11.3.1", "inside scans for weaknesses run at least every three months"},
	{"11.5.1", "intrusions are detected"},
	{"11.5.2", "changes to important files are detected"},
	{"12.3.4", "hardware and software still get security fixes from their maker"},
	{"12.5.1", "a list of every system in scope is kept"},
	{"12.10.5", "alerts from security monitoring are acted on"},
}

// pciByCategory says which requirements a kind of finding touches.
var pciByCategory = map[string][]string{
	"firewall":           {"1.5.1"},
	"exposure":           {"1.2.5", "2.2.4"},
	"network":            {"11.2.1", "12.5.1"},
	"kernel":             {"2.2.1"},
	"integrity":          {"2.2.1"},
	"containers":         {"2.2.1", "7.2.2"},
	"encryption":         {"3.5.1"},
	"tunnel":             {"4.2.1"},
	"protection":         {"5.2.1"},
	"windows-protection": {"5.2.1", "5.3.1"},
	"package-vulns":      {"6.3.1", "6.3.3"},
	"windows-updates":    {"6.3.1", "6.3.3"},
	"pending-updates":    {"6.3.3"},
	"updates":            {"6.3.3"},
	"lifecycle":          {"12.3.4"},
	"key-files":          {"7.2.2", "8.3.2"},
	"access":             {"8.2.8"},
	"events":             {"10.4.1"},
	"pattern":            {"10.4.1", "12.10.5"},
	"persistence":        {"11.5.1"},
	"decoy":              {"11.5.1", "11.5.2"},
	"change":             {"11.5.2"},
	"coverage":           {"11.3.1", "12.5.1"},
	"collector":          {"11.3.1"},
}

// pciByKeyEnd is for the findings from the event log, which share one
// category and differ in what they saw.
var pciByKeyEnd = map[string][]string{
	"/malware":        {"5.2.1", "12.10.5"},
	"/malwarebytes":   {"5.2.1", "12.10.5"},
	"/protection-off": {"5.3.5"},
	"/log-cleared":    {"10.3.2"},
	"/failed-logons":  {"8.3.4"},
	"/service-path":   {"11.5.2"},
}

// pciNotChecked is what the standard asks for and whitehat does not look at.
var pciNotChecked = []string{
	"where card data is stored, and whether it is kept at all (3)",
	"how software is written and changed (6.2, 6.4, 6.5)",
	"sign-in with a second factor (8.4) and the rules for passwords (8.3.6)",
	"entry to rooms and devices (9)",
	"keeping logs for twelve months (10.5.1); whitehat itself keeps 30 days",
	"scans from outside by an approved vendor (11.3.2) and penetration tests (11.4)",
	"policies, training, suppliers and the response plan (12)",
}

// PCIRefs returns the requirement numbers a finding touches, in order.
func PCIRefs(f assess.Finding) []string {
	seen := map[string]bool{}
	for _, id := range pciByCategory[f.Category] {
		seen[id] = true
	}
	for end, ids := range pciByKeyEnd {
		if f.Category == "events" && strings.HasSuffix(f.Key, end) {
			delete(seen, "10.4.1")
			for _, id := range ids {
				seen[id] = true
			}
		}
	}
	var out []string
	for _, r := range pciReqs {
		if seen[r.ID] {
			out = append(out, r.ID)
		}
	}
	return out
}

// PCI lists, for the newest assessment of the folder, which open findings
// touch which requirement of PCI DSS.
func PCI(env string, now time.Time) (string, error) {
	runs, _ := loadRuns(env, now)
	if len(runs) == 0 {
		return "", fmt.Errorf("there is no assessment in %s yet. Run: whitehat assess -env <folder>", env)
	}
	latest := runs[len(runs)-1]
	open := map[string][]assess.Finding{}
	for _, f := range latest.Findings {
		for _, id := range PCIRefs(f) {
			open[id] = append(open[id], f)
		}
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("Open findings by PCI DSS v%s requirement\n", PCIVersion)
	w("Assessment of %s\n\n", latest.At.UTC().Format("2006-01-02 15:04 UTC"))
	w("This points at the places in the standard that whitehat's checks touch. It is\nnot a PCI assessment and proves nothing about compliance. The words after\neach number are whitehat's, not the standard's: read the requirement itself.\n\n")
	touched := 0
	for _, r := range pciReqs {
		fs := open[r.ID]
		if len(fs) == 0 {
			continue
		}
		touched++
		sort.SliceStable(fs, func(i, j int) bool { return fs[i].ID < fs[j].ID })
		w("%-8s %s\n", r.ID, r.About)
		for _, f := range fs {
			w("           %s  %-8s %-14s %s\n", f.ID, f.Severity, f.Host, f.Title)
		}
	}
	if touched == 0 {
		w("No open finding touches a requirement whitehat has a check for.\n")
	}
	w("\nNothing open for:\n")
	for _, r := range pciReqs {
		if len(open[r.ID]) == 0 {
			w("  %-8s %s\n", r.ID, r.About)
		}
	}
	w("\n\"Nothing open\" means whitehat's checks found nothing on the hosts it has an\ninventory of. It does not mean the requirement is met.\n")
	w("\nNot looked at by whitehat:\n")
	for _, s := range pciNotChecked {
		w("  - %s\n", s)
	}
	return b.String(), nil
}
