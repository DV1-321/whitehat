// Package antivirus knows the popular antivirus products by name: how they
// appear in Windows Security, among installed programs, Mac applications and
// Linux packages; what each calls its real-time protection and where it is
// switched on; whether it reports the standard antivirus test file; and, for
// the few that write their findings to the Windows event log, where and with
// which event numbers. It reads nothing itself: callers hand it the names the
// inventory holds.
package antivirus

import (
	"sort"
	"strings"
)

// Product is one antivirus product.
type Product struct {
	// Name is how the owner knows it.
	Name string
	// Words are how its name appears in Windows Security, among installed
	// programs and Mac applications: lower case, matched as whole words.
	Words []string
	// Bundles are the starts of its Mac bundle identifiers.
	Bundles []string
	// Packages are its Linux package names.
	Packages []string
	// Realtime is where its real-time protection is switched on, written to
	// follow "On <host>, ". Empty: the plain advice of Advice.
	Realtime string
	// NoTestFile says that its makers chose not to report the standard
	// antivirus test file, so whitehat's alarm test cannot test it.
	NoTestFile bool
	// Defender is Microsoft's own antivirus, which Windows switches off when
	// another antivirus takes over and on again when none is left.
	Defender bool
	// Managed says it is run by an organization's security team, which sets
	// its protection from a console of its own.
	Managed bool
	// Logs are where it writes its findings in the Windows event log. Most
	// products keep them in a history of their own and have none.
	Logs []Log
	// Mirrored says its logs hold the same events twice, so the busiest of
	// them counts and not their sum. Otherwise each log holds events of its
	// own, as two parts of a product do, and they are added up.
	Mirrored bool
}

// Log is where a product writes its findings in the Windows event log, and
// what its event numbers there mean.
type Log struct {
	// Channel is the event log, as Event Viewer names it.
	Channel string
	// Source is the event source within it: exact, or ending in * for any
	// source that starts so. Empty in a log of the product's own: any source.
	Source string
	// Found is something harmful found; Removed, cleaned, deleted or
	// quarantined; Failed, not cleaned or removed; Off, its protection or its
	// self-defence turned off.
	Found, Removed, Failed, Off []int
}

// IDs are all the event numbers the log is read for.
func (l Log) IDs() []int {
	var ids []int
	for _, set := range [][]int{l.Found, l.Removed, l.Failed, l.Off} {
		ids = append(ids, set...)
	}
	return ids
}

// Kind says what an event number of the log means: found, removed, failed or
// off; empty if the log is not read for it.
func (l Log) Kind(id int) string {
	for kind, set := range map[string][]int{"found": l.Found, "removed": l.Removed, "failed": l.Failed, "off": l.Off} {
		for _, n := range set {
			if n == id {
				return kind
			}
		}
	}
	return ""
}

// Kaspersky Endpoint Security writes 302 and 312 to the Application log by
// default; the rest when its owner ticks them, and all of them to a log of its
// own when "save in local report" is ticked for them.
var kasperskyLog = Log{Found: []int{302}, Removed: []int{306, 307, 323}, Failed: []int{312, 313, 314}, Off: []int{211, 214}}

func logIn(channel, source string, l Log) Log {
	l.Channel, l.Source = channel, source
	return l
}

// Products are the products this version knows, most common first.
var Products = []Product{
	{Name: "Microsoft Defender", Words: []string{"microsoft defender", "windows defender"}, Bundles: []string{"com.microsoft.wdav"}, Packages: []string{"mdatp"}, Defender: true,
		Realtime: "open Windows Security, Virus & threat protection, Manage settings, and turn on Real-time protection and Tamper Protection"},
	{Name: "Malwarebytes", Words: []string{"malwarebytes"}, Bundles: []string{"com.malwarebytes.mbam"}, NoTestFile: true,
		Realtime: "open Malwarebytes and check that every switch under Real-Time Protection is on"},
	{Name: "Norton", Words: []string{"norton"}, Bundles: []string{"com.symantec.mes"},
		Realtime: "open Norton and check that Auto-Protect is on"},
	{Name: "Symantec Endpoint Protection", Words: []string{"symantec endpoint protection", "symantec antivirus"}, Managed: true, Mirrored: true,
		Logs: []Log{
			{Channel: "Application", Source: "Symantec AntiVirus", Found: []int{5, 51}},
			{Channel: "Symantec Endpoint Protection Client", Found: []int{51}},
		}},
	{Name: "McAfee", Words: []string{"mcafee"}, Bundles: []string{"com.mcafee."},
		Realtime: "open McAfee and check that Real-Time Scanning is on"},
	{Name: "Trellix", Words: []string{"trellix"}, Managed: true},
	{Name: "Bitdefender", Words: []string{"bitdefender"}, Bundles: []string{"com.bitdefender.antivirusformac", "com.bitdefender.endpointsecurityformac"}, Packages: []string{"bitdefender-security-tools"},
		Realtime: "open Bitdefender, Protection, Antivirus, and check that Bitdefender Shield is on"},
	{Name: "Avast", Words: []string{"avast"}, Bundles: []string{"com.avast.aafm"},
		Realtime: "open Avast, Menu, Settings, Protection, Core Shields, and check that File Shield is on"},
	{Name: "AVG", Words: []string{"avg"},
		Realtime: "open AVG and check that File Shield is on"},
	{Name: "Avira", Words: []string{"avira"}, Bundles: []string{"com.avira."},
		Realtime: "open Avira, Security, Protection options, and check that Real-Time Protection is on"},
	{Name: "ESET", Words: []string{"eset"}, Bundles: []string{"com.eset."}, Packages: []string{"eea", "efs"},
		Realtime: "open ESET, press F5 for Advanced setup, open Protections, and check that Real-time file system protection is on"},
	{Name: "Kaspersky", Words: []string{"kaspersky"}, Bundles: []string{"com.kaspersky."}, Packages: []string{"kesl"},
		Realtime: "open Kaspersky and check that File Threat Protection is on", Mirrored: true,
		Logs: []Log{logIn("Application", "Kaspersky*", kasperskyLog), logIn("Kaspersky Event Log", "", kasperskyLog)}},
	{Name: "Sophos", Words: []string{"sophos"}, Bundles: []string{"com.sophos."}, Packages: []string{"sophos-spl"},
		Realtime: "open Sophos and check that Real-Time Protection is on",
		Logs: []Log{
			{Channel: "Application", Source: "Sophos", Found: []int{42}},
			{Channel: "Application", Source: "Sophos Anti-Virus", Found: []int{32}},
		}},
	{Name: "Trend Micro", Words: []string{"trend micro"}, Bundles: []string{"com.trendmicro.icore.", "com.trendmicro.tmsm."}, Packages: []string{"ds_agent", "ds-agent"},
		Realtime: "open Trend Micro and check that Real-time Scan is on"},
	// Webroot's staff say it handles the test file without reporting it.
	{Name: "Webroot", Words: []string{"webroot"}, Bundles: []string{"com.webroot."}, NoTestFile: true,
		Realtime: "open Webroot SecureAnywhere, click the gear next to PC Security, and check under Shields that Realtime Shield is on"},
	{Name: "F-Secure", Words: []string{"f-secure", "withsecure"}, Bundles: []string{"com.f-secure.", "com.withsecure."},
		Realtime: "open F-Secure, Device protection, and check that Virus protection is on"},
	{Name: "Panda", Words: []string{"panda dome", "panda free antivirus", "panda endpoint", "panda adaptive defense", "watchguard endpoint"}},
	{Name: "G DATA", Words: []string{"g data"},
		Realtime: "open G DATA, SecurityCenter, and check that Real-time protection is on"},
	{Name: "Emsisoft", Words: []string{"emsisoft"},
		Realtime: "open Emsisoft Anti-Malware, Protection, and check that File Guard is on"},
	{Name: "TotalAV", Words: []string{"totalav"},
		Realtime: "open TotalAV and check that Real-Time Protection is on"},
	{Name: "Intego VirusBarrier", Words: []string{"intego", "virusbarrier"}, Bundles: []string{"com.intego.virusbarrier"}},
	{Name: "CrowdStrike Falcon", Words: []string{"crowdstrike"}, Bundles: []string{"com.crowdstrike."}, Packages: []string{"falcon-sensor"}, Managed: true},
	{Name: "SentinelOne", Words: []string{"sentinelone", "sentinel agent"}, Bundles: []string{"com.sentinelone."}, Packages: []string{"sentinelagent"}, Managed: true},
	{Name: "ClamAV", Words: []string{"clamav", "clamxav"}, Bundles: []string{"uk.co.markallan.clamxav"}, Packages: []string{"clamav", "clamav-daemon", "clamd"}},
}

// Find returns the product a name from Windows Security, an installed
// program or a Mac application belongs to.
func Find(name string) (Product, bool) {
	n := strings.ToLower(name)
	for _, p := range Products {
		for _, w := range p.Words {
			if hasWord(n, w) {
				return p, true
			}
		}
	}
	return Product{}, false
}

// FindBundle returns the product a Mac bundle identifier belongs to.
func FindBundle(id string) (Product, bool) {
	id = strings.ToLower(id)
	for _, p := range Products {
		for _, b := range p.Bundles {
			if strings.HasPrefix(id, b) {
				return p, true
			}
		}
	}
	return Product{}, false
}

// FindPackage returns the product a Linux package belongs to.
func FindPackage(name string) (Product, bool) {
	name = strings.ToLower(name)
	for _, p := range Products {
		for _, k := range p.Packages {
			if name == k {
				return p, true
			}
		}
	}
	return Product{}, false
}

// FindLog returns the product, and its log, that an event of the given log
// and source belongs to.
func FindLog(channel, source string) (Product, Log, bool) {
	for _, p := range Products {
		for _, l := range p.Logs {
			if !strings.EqualFold(l.Channel, channel) {
				continue
			}
			pre, wild := strings.CutSuffix(l.Source, "*")
			switch {
			case l.Source == "",
				wild && len(source) >= len(pre) && strings.EqualFold(source[:len(pre)], pre),
				!wild && strings.EqualFold(source, l.Source):
				return p, l, true
			}
		}
	}
	return Product{}, Log{}, false
}

// Advice is where to check the real-time protection of the antivirus a name
// belongs to, written to follow "On <host>, ".
func Advice(name string) string {
	p, ok := Find(name)
	switch {
	case ok && p.Realtime != "":
		return p.Realtime
	case ok && p.Managed:
		return "ask whoever looks after " + p.Name + " for you to check that its real-time protection is on"
	case ok:
		return "open " + p.Name + " and check that its real-time protection is on"
	}
	return "open " + name + " and check that its real-time protection is on"
}

// TestFileTests says whether the standard antivirus test file tests the
// antivirus that is on, given the names Windows Security gives for the
// products that are on. It does unless every one of them is known not to
// report it; with none on, or none known, the test is made, as a test that
// fails says more than one not made. If not, why not.
func TestFileTests(on []string) (bool, string) {
	var skip []string
	for _, n := range on {
		p, ok := Find(n)
		if !ok || !p.NoTestFile {
			return true, ""
		}
		skip = append(skip, p.Name)
	}
	if len(skip) == 0 {
		return true, ""
	}
	skip = unique(skip)
	return false, strings.Join(skip, " and ") + ", the antivirus that is on here, does not report the standard antivirus test file: its makers chose not to"
}

// hasWord says whether w appears in n with no letter or digit on either side.
func hasWord(n, w string) bool {
	for i := 0; ; {
		j := strings.Index(n[i:], w)
		if j < 0 {
			return false
		}
		j += i
		end := j + len(w)
		if (j == 0 || !alnum(n[j-1])) && (end == len(n) || !alnum(n[end])) {
			return true
		}
		i = j + 1
	}
}

func alnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func unique(s []string) []string {
	sort.Strings(s)
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}
