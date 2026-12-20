// Package antivirus knows the popular antivirus products by name: how they
// appear in Windows Security, among installed programs, Mac applications and
// Linux packages; what each calls its real-time protection and where it is
// switched on; and whether it reports the standard antivirus test file. It
// reads nothing itself: callers hand it the names the inventory holds.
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
}

// Products are the products this version knows, most common first.
var Products = []Product{
	{Name: "Microsoft Defender", Words: []string{"microsoft defender", "windows defender"}, Bundles: []string{"com.microsoft.wdav"}, Packages: []string{"mdatp"}, Defender: true,
		Realtime: "open Windows Security, Virus & threat protection, Manage settings, and turn on Real-time protection and Tamper Protection"},
	{Name: "Malwarebytes", Words: []string{"malwarebytes"}, Bundles: []string{"com.malwarebytes."}, NoTestFile: true,
		Realtime: "open Malwarebytes and check that every switch under Real-Time Protection is on"},
	{Name: "Norton", Words: []string{"norton"}, Bundles: []string{"com.norton.", "com.symantec.mes"},
		Realtime: "open Norton, Settings, Antivirus, and check that Auto-Protect is on"},
	{Name: "Symantec Endpoint Protection", Words: []string{"symantec endpoint protection", "symantec antivirus"}, Managed: true},
	{Name: "McAfee", Words: []string{"mcafee"}, Bundles: []string{"com.mcafee."},
		Realtime: "open McAfee, then Real-Time Scanning, and check that it is on"},
	{Name: "Trellix", Words: []string{"trellix"}, Managed: true},
	{Name: "Bitdefender", Words: []string{"bitdefender"}, Bundles: []string{"com.bitdefender."}, Packages: []string{"bitdefender-security-tools"},
		Realtime: "open Bitdefender, Protection, Antivirus, and check that Bitdefender Shield is on"},
	{Name: "Avast", Words: []string{"avast"}, Bundles: []string{"com.avast.av", "com.avast.avast"},
		Realtime: "open Avast, Protection, Core Shields, and check that the shields are on"},
	{Name: "AVG", Words: []string{"avg"}, Bundles: []string{"com.avg.antivirus"}},
	{Name: "Avira", Words: []string{"avira"}, Bundles: []string{"com.avira."}},
	{Name: "ESET", Words: []string{"eset"}, Bundles: []string{"com.eset."}, Packages: []string{"eset-endpoint-antivirus"},
		Realtime: "open ESET, Setup, Computer protection, and check that Real-time file system protection is on"},
	{Name: "Kaspersky", Words: []string{"kaspersky"}, Bundles: []string{"com.kaspersky."}, Packages: []string{"kesl"},
		Realtime: "open Kaspersky and check that File Threat Protection is on"},
	{Name: "Sophos", Words: []string{"sophos"}, Bundles: []string{"com.sophos."}, Packages: []string{"sophos-spl"}},
	{Name: "Trend Micro", Words: []string{"trend micro"}, Bundles: []string{"com.trendmicro."}, Packages: []string{"ds_agent"}},
	{Name: "Webroot", Words: []string{"webroot"}, Bundles: []string{"com.webroot."},
		Realtime: "open Webroot SecureAnywhere, PC Security, Shields, and check that Realtime Shield is on"},
	{Name: "F-Secure", Words: []string{"f-secure", "withsecure"}, Bundles: []string{"com.f-secure.", "com.withsecure."}},
	{Name: "Panda", Words: []string{"panda dome", "panda free antivirus", "panda adaptive defense", "watchguard endpoint"}},
	{Name: "G DATA", Words: []string{"g data"}},
	{Name: "Emsisoft", Words: []string{"emsisoft"},
		Realtime: "open Emsisoft Anti-Malware, Protection, and check that File Guard is on"},
	{Name: "TotalAV", Words: []string{"totalav"}},
	{Name: "Intego VirusBarrier", Words: []string{"intego", "virusbarrier"}, Bundles: []string{"com.intego."}},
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
