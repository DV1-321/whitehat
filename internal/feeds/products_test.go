package feeds

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The name Windows shows decides which program a row is; a name that only
// looks like one is no match.
func TestInstalledProduct(t *testing.T) {
	for _, c := range []struct{ name, version, id, v string }{
		{"7-Zip 26.06 (x64)", "26.06", "7-zip", "26.06"},
		{"Mozilla Firefox (x64 en-US)", "161.0.1", "firefox", "161.0.1"},
		{"Mozilla Firefox ESR (x64 en-US)", "140.3.0", "firefox-esr", "140.3.0"},
		{"Python 3.12.10 (64-bit)", "3.12.10150.0", "python", "3.12.10"},
		{"Git", "2.56.0.4", "git", "2.56.0.4"},
		{"Git version 2.32.0.2", "2.32.0.2", "git", "2.32.0.2"},
		{"Git version 2.28.0", "2.28.0", "git", "2.28.0"},
		// msysgit, Git for Windows before 2.0: every release was a "preview".
		{"Git version 1.9.5-preview20150319", "1.9.5-preview20150319", "git", "1.9.5"},
		{"LibreOffice 26.2.7.2", "26.2.7.2", "libreoffice", "26.2.7"}, // the second build of release 26.2.7
		{"LibreOffice 26.8.2.2", "26.8.2.2", "libreoffice", "26.8.2"},
		{"LibreOffice 7.6.5.2", "7.6.5", "libreoffice", "7.6.5"},
		{"Microsoft Build of OpenJDK  17.0.21.0.2+1 (x64)", "17.0.21.21", "java", "17.0.21.0.2"},
		{"Microsoft Build of OpenJDK  17.0.21.1+2 (x64)", "17.0.21.102", "java", "17.0.21.1"},
		{"Eclipse Temurin JDK with Hotspot 17.0.8.1+1 (x64)", "17.0.8.101", "java", "17.0.8.1"},
		{"Java(TM) SE Development Kit 17.0.12 (64-bit)", "17.0.12.0", "java", "17.0.12"},
		{"Eclipse Temurin JRE with Hotspot 8u432-b06 (x64)", "8.0.432.6", "java", "8.0.432"},
		{"Eclipse Temurin JDK with Hotspot 8u442-b06 (x64)", "8.0.442.6", "java", "8.0.442"},
		{"Java 8 Update 431 (64-bit)", "8.0.4310.10", "java", "8.0.431"},
		{"Eclipse Temurin JDK with Hotspot 21.0.5+11 (x64)", "21.0.5.11", "java", "21.0.5"},
	} {
		p, v, ok := InstalledProduct(c.name, c.version)
		if !ok || p.ID != c.id || v != c.v {
			t.Errorf("%q %q: got %q %q %v, want %q %q", c.name, c.version, p.ID, v, ok, c.id, c.v)
		}
	}
	for _, name := range []string{"Python 3.12.10 Core Interpreter (64-bit)", "Python Launcher", "GitHub Desktop", "Git LFS", "JavaScript Tools", "Google Chrome Helper", "7-Zip", "Microsoft 365 - en-us",
		"LibreOffice 26.2 Help Pack (English (United Kingdom))", "LibreOffice 25.8 Help Pack (German)", "LibreOffice 25.2.3.1 SDK",
		"Git LFS version 3.4.0", "Git Credential Manager", "Git Extensions 4.2.1", "TortoiseGit 2.15.0.0 (64 bit)", "Git version 2.32.0-rc0.windows.1"} {
		if p, _, ok := InstalledProduct(name, "1.2.3"); ok {
			t.Errorf("%q was taken for %s", name, p.ID)
		}
	}
	if _, _, ok := InstalledProduct("Git", "unknown"); ok {
		t.Error("a version that is no number was taken")
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"26.06", "26.6.0", 0}, {"26.06", "26.03", 1}, {"9.20", "21.02", -1}, {"2.56.0.4", "2.56.1", -1}, {"131.0.6778.86", "131.0.6778.9", 1}} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s: %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func affected(vendor, product string, versions ...[4]string) cveAffected {
	a := cveAffected{Vendor: vendor, Product: product}
	for _, v := range versions {
		a.Versions = append(a.Versions, cveVersion{Version: v[0], Status: v[1], LessThan: v[2], LessThanOrEqual: v[3]})
	}
	return a
}

// Only the ways of writing versions that can be compared are read.
func TestProductRanges(t *testing.T) {
	id, r, _ := productRanges(affected("RARLAB", "WinRAR", [4]string{"0", "affected", "7.23", ""}))
	if id != "winrar" || len(r) != 1 || r[0] != (Range{Lt: "7.23"}) {
		t.Errorf("winrar: %q %+v", id, r)
	}
	_, r, _ = productRanges(affected("Wireshark Foundation", "Wireshark", [4]string{">=4.0.0, <4.0.6", "affected", "", ""}, [4]string{"<= 3.6.14", "affected", "", ""}, [4]string{"4.2.0", "unaffected", "", ""}))
	if len(r) != 2 || r[0] != (Range{From: "4.0.0", Lt: "4.0.6"}) || r[1] != (Range{Le: "3.6.14"}) {
		t.Errorf("wireshark: %+v", r)
	}
	// Ends that are no version, a start with no end, words: left out.
	_, r, _ = productRanges(affected("Google", "Chrome",
		[4]string{"16.0.1", "affected", "https://example.invalid/releases", ""},
		[4]string{"0", "affected", "*", ""},
		[4]string{">= 5.0", "affected", "", ""},
		[4]string{"all versions", "affected", "", ""},
		[4]string{"unspecified", "affected", "", ""},
		[4]string{"1.2.3", "affected", "", ""}))
	if len(r) != 1 || r[0] != (Range{Eq: "1.2.3"}) {
		t.Errorf("unreadable entries were kept: %+v", r)
	}
	if id, r, _ := productRanges(affected("bx33661", "Wireshark-MCP", [4]string{"<= 1.1.5", "affected", "", ""})); id != "" || r != nil {
		t.Errorf("a product that only shares a word was taken: %q %+v", id, r)
	}
	if id, _, _ := productRanges(affected("mozilla", "firefox_esr", [4]string{"0", "affected", "140.1", ""})); id != "firefox-esr" {
		t.Errorf("firefox_esr: %q", id)
	}
	_, r, _ = productRanges(affected("Oracle Corporation", "Oracle Java SE", [4]string{"Oracle Java SE: 8u511", "affected", "", ""}, [4]string{"8u511-perf", "affected", "", ""}, [4]string{"17.0.21", "affected", "", ""}))
	if got := uniqRanges(r); len(got) != 2 || got[0] != (Range{Eq: "8.0.511"}) || got[1] != (Range{Eq: "17.0.21"}) {
		t.Errorf("java: %+v", got)
	}
}

func TestAffects(t *testing.T) {
	two, _ := ProductByID("python")
	major, _ := ProductByID("node.js")
	none, _ := ProductByID("7-zip")
	jv, _ := ProductByID("java")
	yes := func(c ProductCVE, v, fixed string, p Product) {
		t.Helper()
		if ok, f := c.Affects(v, p); !ok || f != fixed {
			t.Errorf("%s: got %v %q, want affected, fixed %q", v, ok, f, fixed)
		}
	}
	no := func(c ProductCVE, v string, p Product) {
		t.Helper()
		if ok, _ := c.Affects(v, p); ok {
			t.Errorf("%s was counted as affected", v)
		}
	}
	one := ProductCVE{Ranges: []Range{{Lt: "26.03"}}}
	yes(one, "26.02", "26.03", two)
	no(one, "26.03", two)
	no(one, "26.06", two)

	// Two lines of releases, each "before": a version counts against its own
	// line, or when it is older than both.
	lines := ProductCVE{Ranges: []Range{{Lt: "5.0.38"}, {Lt: "5.1.20"}}}
	lines2 := ProductCVE{Ranges: []Range{{Lt: "22.14.1"}, {Lt: "24.22.3"}}}
	yes(lines, "5.0.30", "5.0.38", two)
	no(lines, "5.0.40", two)
	yes(lines, "5.1.10", "5.1.20", two)
	no(lines, "5.1.20", two)
	yes(lines, "4.3.12", "5.0.38", two)
	no(lines, "6.0.0", two)

	// Node.js keeps whole major versions alive: 24.19 is of the 24 line.
	yes(lines2, "24.19.0", "24.22.3", major)
	no(lines2, "24.19.0", two) // read as Python's lines it would be missed, which is why Line exists
	no(lines2, "22.15.0", major)
	no(lines2, "23.1.0", major) // a line the record does not name
	yes(lines2, "20.9.0", "22.14.1", major)
	// A program without lines: before the highest statement.
	yes(lines, "5.0.40", "5.1.20", none)
	no(lines, "5.1.20", none)

	mixed := ProductCVE{Ranges: []Range{{Lt: "3.10.22"}, {From: "3.12.0", Lt: "3.12.15"}, {From: "3.13.0", Le: "3.13.16"}, {Eq: "3.15.0"}}}
	yes(mixed, "3.12.10", "3.12.15", two)
	no(mixed, "3.12.15", two)
	yes(mixed, "3.13.16", "a release later than 3.13.16", two)
	no(mixed, "3.11.9", two)
	yes(mixed, "3.9.1", "3.10.22", two)
	yes(mixed, "3.15", "", two)

	java := ProductCVE{Ranges: []Range{{Eq: "8.0.511"}, {Eq: "17.0.21"}}}
	yes(java, "17.0.21", "a release later than 17.0.21", jv)
	yes(java, "17.0.9", "a release later than 17.0.21", jv)
	yes(java, "8.0.431", "a release later than 8.0.511", jv)
	no(java, "17.0.22", jv)
	no(java, "21.0.5", jv) // a line the record does not name
	no(java, "", jv)

	// Node.js: the last affected release of a line, and a whole line that
	// gets no more fixes.
	node := ProductCVE{Ranges: []Range{{From: "22", Le: "22.23.3"}, {From: "24", Le: "24.22.0"}, {All: "18"}}}
	yes(node, "24.19.0", "a release later than 24.22.0", major)
	yes(node, "24.0.0", "a release later than 24.22.0", major)
	no(node, "24.22.1", major)
	yes(node, "22.1.0", "a release later than 22.23.3", major)
	no(node, "20.19.0", major)
	yes(node, "18.20.8", NoFixInLine, major)
	no(node, "180.1.0", major)
}

// What the vendor's entries say about platforms, prereleases, last affected
// releases, whole lines and "affected unless" is read as it is meant; what
// cannot be read exactly is left out.
func TestProductRangesShapes(t *testing.T) {
	read := func(a cveAffected) []Range {
		t.Helper()
		_, r, _ := productRanges(a)
		return r
	}
	// Platforms that name only other systems: nothing is read, and the entry
	// counts as said (see programRanges). Windows, or no system named, is read.
	docker := cveAffected{Vendor: "Docker", Product: "Docker Desktop", Versions: []cveVersion{{Version: "4.62.0", Status: "affected", LessThan: "4.68.0"}}}
	for _, pl := range [][]string{{"MacOS"}, {"MacOS", "Linux"}, {"POSIX"}} {
		docker.Platforms = pl
		if id, r, said := productRanges(docker); id != "docker-desktop" || r != nil || !said {
			t.Errorf("%v: %q %+v %v", pl, id, r, said)
		}
	}
	for _, pl := range [][]string{nil, {"Windows"}, {"Windows (Hyper-V)"}, {"MacOS", "Windows"}, {"Unknown"}, {"x86"}} {
		docker.Platforms = pl
		if r := read(docker); len(r) != 1 || r[0] != (Range{From: "4.62.0", Lt: "4.68.0"}) {
			t.Errorf("%v: %+v", pl, r)
		}
	}
	// Every version is affected except from 4.98.0 on.
	unless := cveAffected{Vendor: "Docker", Product: "Docker Desktop", DefaultStatus: "affected", Platforms: []string{"Windows"},
		Versions: []cveVersion{{Version: "4.98.0", Status: "unaffected", LessThan: "*", VersionType: "semver"}}}
	if r := read(unless); len(r) != 1 || r[0] != (Range{Lt: "4.98.0"}) {
		t.Errorf("affected unless: %+v", r)
	}
	unless.Versions = append(unless.Versions, cveVersion{Version: "4.90.0", Status: "unaffected"})
	if r := read(unless); r != nil {
		t.Errorf("a longer affected-unless entry was read: %+v", r)
	}

	// Prereleases: Python's own way only with its versionType, the hyphen way
	// for any.
	py := cveAffected{Vendor: "Python Software Foundation", Product: "CPython", Versions: []cveVersion{
		{Version: "3.14.0a1", Status: "affected", LessThan: "3.14.5rc1", VersionType: "python"},
		{Version: "0", Status: "affected", LessThan: "3.15.0a6", VersionType: "python"},
		{Version: "3.13.0a1", Status: "affected", LessThan: "3.13.0a3", VersionType: "python"}, // no release at all
		{Version: "3.16.0a1", Status: "affected", LessThan: "3.16.0", VersionType: "python"},   // no release at all
		{Version: "3.12.0", Status: "affected", LessThanOrEqual: "3.12.4rc1", VersionType: "python"},
		{Version: "3.11.0b1", Status: "affected", LessThan: "3.11.2", VersionType: "custom"}, // not Python's own way here: open start
	}}
	want := []Range{{From: "3.14.0", Lt: "3.14.5"}, {Lt: "3.15.0"}, {From: "3.12.0", Lt: "3.12.4"}, {Lt: "3.11.2"}}
	if r := read(py); fmt.Sprint(r) != fmt.Sprint(want) {
		t.Errorf("python: %+v, want %+v", r, want)
	}
	git := cveAffected{Vendor: "Git", Product: "Git", Versions: []cveVersion{{Version: "2.50.0-rc0", Status: "affected", LessThan: "2.50.2", VersionType: "semver"}}}
	if r := read(git); len(r) != 1 || r[0] != (Range{From: "2.50.0", Lt: "2.50.2"}) {
		t.Errorf("git: %+v", r)
	}
	// A prerelease named alone is that prerelease, not the release after it.
	for _, a := range []cveAffected{
		{Vendor: "Git", Product: "Git", Versions: []cveVersion{{Version: "2.50.0-rc0", Status: "affected", VersionType: "semver"}}},
		{Vendor: "Python Software Foundation", Product: "CPython", Versions: []cveVersion{{Version: "3.14.0b3", Status: "affected", VersionType: "python"}}},
	} {
		if id, r, said := productRanges(a); id == "" || r != nil || !said {
			t.Errorf("%+v: %q %+v %v", a.Versions[0], id, r, said)
		}
	}
	// ZDI's tested build, as Windows names it (CVE-2025-0411, CVE-2025-6218):
	// that one release, like its plain "24.06". Anything more is not read.
	zip, _ := ProductByID("7-zip")
	r := read(affected("7-Zip", "7-Zip", [4]string{"24.08 (x64)", "affected", "", ""}))
	if len(r) != 1 || r[0] != (Range{Eq: "24.08"}) {
		t.Errorf("7-zip tested build: %+v", r)
	}
	for v, hit := range map[string]bool{"24.08": true, "24.09": false, "24.07": false} {
		if ok, _ := (ProductCVE{Ranges: r}).Affects(v, zip); ok != hit {
			t.Errorf("7-zip %s by a 24.08 record: %v", v, ok)
		}
	}
	if r := read(affected("RARLAB", "WinRAR", [4]string{"7.11 (64-bit)", "affected", "", ""})); len(r) != 1 || r[0] != (Range{Eq: "7.11"}) {
		t.Errorf("winrar tested build: %+v", r)
	}
	for _, v := range [][4]string{
		{"7.00 beta 4 (64-bit)", "affected", "", ""}, // a beta: no release
		{"24.08 (x86)", "affected", "", ""},
		{"24.08 (X64)", "affected", "", ""},
		{"24 (x64)", "affected", "", ""},
		{"24.08 (x64)", "unaffected", "", ""},
	} {
		if r := read(affected("RARLAB", "WinRAR", v)); r != nil {
			t.Errorf("%q was read: %+v", v, r)
		}
	}
	for _, s := range []string{"2016 (64-bit edition)", "4.3 (32-bit)", "5.61 32 Bit", "1.7.0.26 x64", "1.7.0.12 (Win64)"} {
		if r, ok := versionRange(cveVersion{Version: s, Status: "affected"}, zip); ok || r != (Range{}) {
			t.Errorf("%q was read: %+v", s, r)
		}
	}

	// Node.js: "24.22.0 up to and including 24.22.0" is the last affected
	// release of the 24 line; "18.0" up to "18.*" is all of the 18 line.
	node := cveAffected{Vendor: "nodejs", Product: "node", Versions: []cveVersion{
		{Version: "24.22.0", Status: "affected", LessThanOrEqual: "24.22.0", VersionType: "semver"},
		{Version: "20.0", Status: "affected", LessThanOrEqual: "20.19.1", VersionType: "semver"},
		{Version: "18.0", Status: "affected", LessThan: "18.*", VersionType: "semver"},
		{Version: "18.4", Status: "affected", LessThan: "18.*", VersionType: "semver"}, // not the start of the line
	}}
	want = []Range{{From: "24", Le: "24.22.0"}, {From: "20.0", Le: "20.19.1"}, {All: "18"}}
	if r := read(node); fmt.Sprint(r) != fmt.Sprint(want) {
		t.Errorf("node.js: %+v, want %+v", r, want)
	}
	// Elsewhere one release up to and including itself is that release only.
	if r := read(affected("Git", "Git", [4]string{"2.45.0", "affected", "", "2.45.0"})); len(r) != 1 || r[0] != (Range{From: "2.45.0", Le: "2.45.0"}) {
		t.Errorf("git: %+v", r)
	}

	// A list of versions is not a range.
	if r := read(affected("nodejs", "node.js", [4]string{"20.12.0, 21.7.2, 18.20.0", "affected", "", ""})); r != nil {
		t.Errorf("a list was read: %+v", r)
	}

	// Java: GraalVM's releases in the same records are not Java's.
	java := read(affected("Oracle Corporation", "Java SE JDK and JRE",
		[4]string{"Oracle GraalVM Enterprise Edition:21.3.0", "affected", "", ""},
		[4]string{"Oracle GraalVM for JDK:21", "affected", "", ""},
		[4]string{"Oracle Java SE:17.0.1", "affected", "", ""},
		[4]string{"21.3.8", "affected", "", ""},
		[4]string{"Java SE Embedded:8u281", "affected", "", ""}))
	if want := []Range{{Eq: "17.0.1"}, {Eq: "8.0.281"}}; fmt.Sprint(java) != fmt.Sprint(want) {
		t.Errorf("java: %+v, want %+v", java, want)
	}
	// Oracle's records of 2017 to 2020 (product "Java"): one list per product,
	// split over the statements; a product's name holds up to the next name.
	java = read(affected("Oracle Corporation", "Java", // CVE-2018-2579
		[4]string{"Java SE: 6u171", "affected", "", ""},
		[4]string{"7u161", "affected", "", ""},
		[4]string{"8u152", "affected", "", ""},
		[4]string{"9.0.1; Java SE Embedded: 8u151; JRockit: R28.3.16", "affected", "", ""}))
	if want := []Range{{Eq: "6.0.171"}, {Eq: "7.0.161"}, {Eq: "8.0.152"}, {Eq: "9.0.1"}, {Eq: "8.0.151"}}; fmt.Sprint(java) != fmt.Sprint(want) {
		t.Errorf("java list: %+v, want %+v", java, want)
	}
	java = read(affected("Oracle Corporation", "Java", // CVE-2019-2894
		[4]string{"Java SE: 7u231, 8u221, 11.0.4, 13", "affected", "", ""},
		[4]string{"Java SE Embedded: 8u221", "affected", "", ""}))
	if want := []Range{{Eq: "7.0.231"}, {Eq: "8.0.221"}, {Eq: "11.0.4"}, {Eq: "13.0.0"}, {Eq: "8.0.221"}}; fmt.Sprint(java) != fmt.Sprint(want) {
		t.Errorf("java list: %+v, want %+v", java, want)
	}
	// Two statements written as one (CVE-2020-14779 and six more): Java 15 was
	// lost when only the last label counted.
	java = read(affected("Oracle Corporation", "Java SE JDK and JRE",
		[4]string{"Java SE: 7u271", "affected", "", ""}, [4]string{"8u261", "affected", "", ""},
		[4]string{"11.0.8", "affected", "", ""}, [4]string{"15; Java SE Embedded: 8u261", "affected", "", ""}))
	if want := []Range{{Eq: "7.0.271"}, {Eq: "8.0.261"}, {Eq: "11.0.8"}, {Eq: "15.0.0"}, {Eq: "8.0.261"}}; fmt.Sprint(java) != fmt.Sprint(want) {
		t.Errorf("java parts: %+v, want %+v", java, want)
	}
	// Releases under another product's name are not Java SE's.
	if id, r, said := productRanges(affected("Oracle Corporation", "Java", [4]string{"Java Advanced Management Console: 2.6", "affected", "", ""})); id != "java" || r != nil || said { // CVE-2017-10104
		t.Errorf("management console: %q %+v %v", id, r, said)
	}
	if r := read(affected("Oracle Corporation", "Java", [4]string{"JRockit: R28.3.16", "affected", "", ""}, [4]string{"9.0.1", "affected", "", ""})); r != nil {
		t.Errorf("a release after JRockit's name was read: %+v", r)
	}
	// One entry for Java SE and both GraalVMs (CVE-2026-60589): only the
	// versions labeled Java SE are read; a bare number there is not.
	combined := affected("Oracle Corporation", "Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition",
		[4]string{"Oracle Java SE:8u501", "affected", "", ""},
		[4]string{"Oracle Java SE:11.0.32", "affected", "", ""},
		[4]string{"Oracle Java SE:17.0.20", "affected", "", ""},
		[4]string{"Oracle Java SE:21.0.12", "affected", "", ""},
		[4]string{"Oracle Java SE:25.0.4", "affected", "", ""},
		[4]string{"Oracle Java SE:26.0.2", "affected", "", ""},
		[4]string{"Oracle GraalVM for JDK:17.0.20", "affected", "", ""},
		[4]string{"Oracle GraalVM for JDK:21.0.12", "affected", "", ""},
		[4]string{"Oracle GraalVM Enterprise Edition:21.3.19", "affected", "", ""},
		[4]string{"17.0.21", "affected", "", ""})
	if id, r, said := productRanges(combined); id != "java" || !said ||
		fmt.Sprint(r) != fmt.Sprint([]Range{{Eq: "8.0.501"}, {Eq: "11.0.32"}, {Eq: "17.0.20"}, {Eq: "21.0.12"}, {Eq: "25.0.4"}, {Eq: "26.0.2"}}) {
		t.Errorf("combined java: %q %+v %v", id, r, said)
	}
	// Oracle's JavaFX and GraalVM alone are other products.
	for _, p := range []string{"Oracle JavaFX", "Oracle GraalVM for JDK", "GraalVM"} {
		if id, _, _ := productRanges(affected("Oracle Corporation", p, [4]string{"Oracle Java SE:21.0.12", "affected", "", ""})); id != "" {
			t.Errorf("%s was taken as %q", p, id)
		}
	}
}

// The vendor's entries come first: CISA's added entries are read for a program
// only when the vendor's say nothing readable about it, and never when the
// vendor's are about other systems. Records a program's NotHere lists are
// left out.
func TestProgramRanges(t *testing.T) {
	cna := []cveAffected{affected("Python Software Foundation", "CPython", [4]string{"3.13.0a1", "affected", "3.13.0rc2", ""})}
	cna[0].Versions[0].VersionType = "python"
	adp := []cveAffected{affected("python_software_foundation", "cpython", [4]string{"0", "affected", "", "3.13.0"})}
	if by := programRanges("CVE-2024-8088", cna, adp); len(by) != 0 {
		t.Errorf("ADP read over the vendor's: %+v", by)
	}
	if by := programRanges("CVE-2024-8088", nil, adp); len(by["python"]) != 1 || by["python"][0] != (Range{Le: "3.13.0"}) {
		t.Errorf("ADP alone: %+v", by)
	}
	mac := []cveAffected{affected("Python Software Foundation", "CPython", [4]string{"0", "affected", "3.12.9", ""})}
	mac[0].Platforms = []string{"MacOS", "Linux"}
	if by := programRanges("CVE-2024-12254", mac, adp); len(by) != 0 {
		t.Errorf("ADP brought back an entry about other systems: %+v", by)
	}
	ts := []cveAffected{affected("tailscale", "tailscale", [4]string{">= 1.34.0, < 1.38.2", "affected", "", ""})}
	if by := programRanges("CVE-2023-28436", ts, nil); len(by) != 0 {
		t.Errorf("a FreeBSD-only record was kept: %+v", by)
	}
	if by := programRanges("CVE-2022-41924", ts, nil); len(by["tailscale"]) != 1 {
		t.Errorf("another Tailscale record was dropped: %+v", by)
	}
	x, err := ParseProductIndex(strings.NewReader(`{"catalog":` + fmt.Sprint(productCatalog) + `}
{"cve":"CVE-2023-28436","product":"tailscale","ranges":[{"from":"1.34.0","lt":"1.38.2"}]}
{"cve":"CVE-2026-0004","product":"node.js","ranges":[{"all":"18"},{"all":"18.1"},{"all":"x"}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if x.Len() != 1 || len(x.For("node.js")) != 1 || len(x.For("node.js")[0].Ranges) != 1 {
		t.Errorf("index: %d records, node.js %+v", x.Len(), x.For("node.js"))
	}
}

// The index is made from the archive in the same pass as the decision
// points, read back with every value checked, and made again when the list
// of programs has changed.
func TestProductIndex(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	add := func(name, body string) {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	const ssvc = `{"other":{"type":"ssvc","content":{"options":[{"Exploitation":"poc"},{"Automatable":"no"},{"Technical Impact":"total"}]}}}`
	for i := 0; i < 1100; i++ {
		add(fmt.Sprintf("r/2024/CVE-2024-%04d.json", i), `{"containers":{"adp":[{"metrics":[`+ssvc+`]}]}}`)
	}
	add("r/2026/CVE-2026-10001.json", `{"cveMetadata":{"state":"PUBLISHED"},"containers":{"cna":{"title":"Heap overflow <b>in the archive reader</b>","affected":[{"vendor":"7-Zip","product":"7-Zip","versions":[{"version":"0","status":"affected","lessThan":"26.03","versionType":"custom"}]}],"metrics":[{"cvssV3_1":{"baseSeverity":"HIGH"}}]},"adp":[{"metrics":[`+ssvc+`]}]}}`)
	add("r/2026/CVE-2026-10002.json", `{"cveMetadata":{"state":"REJECTED"},"containers":{"cna":{"affected":[{"vendor":"7-Zip","product":"7-Zip","versions":[{"version":"0","status":"affected","lessThan":"99.0"}]}]}}}`)
	add("r/2026/CVE-2026-10003.json", `{"containers":{"cna":{"descriptions":[{"value":"A flaw in the product of another maker"}],"affected":[{"vendor":"someone","product":"7-Zip plugin","versions":[{"version":"0","status":"affected","lessThan":"99.0"}]}]},"adp":[{"affected":[{"vendor":"git","product":"git","versions":[{"version":"< 2.56.1","status":"affected"}]}],"metrics":[{"cvssV3_1":{"baseSeverity":"shout"}}]}]}}`)
	// Chrome's own records: one for Windows, one for Android only, whose CISA
	// entry names no system.
	add("r/2026/CVE-2026-2441.json", `{"cveMetadata":{"state":"PUBLISHED","assignerShortName":"Chrome"},"containers":{"cna":{"descriptions":[{"lang":"en","value":"Use after free in CSS in Google Chrome prior to 145.0.7632.75 allowed a remote attacker to execute arbitrary code."}],"affected":[{"vendor":"Google","product":"Chrome","versions":[{"version":"145.0.7632.75","status":"affected","lessThan":"145.0.7632.75","versionType":"custom"}]}]}}}`)
	add("r/2026/CVE-2026-102303.json", `{"cveMetadata":{"state":"PUBLISHED","assignerShortName":"Chrome"},"containers":{"cna":{"descriptions":[{"lang":"en","value":"Use after free in Navigation in Google Chrome on on Android prior to 154.0.8037.92 allowed a remote attacker."}],"affected":[{"vendor":"Google","product":"Chrome","versions":[{"version":"154.0.8037.92","status":"affected","lessThan":"154.0.8037.92","versionType":"custom"}]}]},"adp":[{"affected":[{"vendor":"google","product":"chrome","versions":[{"version":"0","status":"affected","lessThan":"154.0.8037.92"}]}]}]}}`)
	tw.Close()
	zw.Close()

	s := NewStore(t.TempDir())
	os.MkdirAll(filepath.Dir(s.path(ssvcFile)), 0o750)
	if err := os.WriteFile(s.path(ssvcFile), buf.Bytes(), 0o640); err != nil {
		t.Fatal(err)
	}
	// Load makes the index from the archive that is already there.
	d := s.Load(LoadOptions{})
	if d.Products.Len() != 3 || d.SSVC.Len() != 1101 {
		t.Fatalf("loaded %d records about programs and %d decision points; problems: %v", d.Products.Len(), d.SSVC.Len(), d.Problems)
	}
	z := d.Products.For("7-zip")
	if len(z) != 1 || z[0].CVE != "CVE-2026-10001" || z[0].Severity != "high" || z[0].Title == "" || len(z[0].Ranges) != 1 {
		t.Errorf("7-zip: %+v", z)
	}
	if g := d.Products.For("git"); len(g) != 1 || g[0].Severity != "" || g[0].Ranges[0] != (Range{Lt: "2.56.1"}) || g[0].Title == "" {
		t.Errorf("git: %+v", g)
	}
	if c := d.Products.For("chrome"); len(c) != 1 || c[0].CVE != "CVE-2026-2441" || fmt.Sprint(c[0].Ranges) != fmt.Sprint([]Range{{Lt: "145.0.7632.75"}}) {
		t.Errorf("chrome: %+v", c)
	}

	// An index for another list of programs is refused and made again.
	os.WriteFile(s.path(productIndex), []byte("{\"catalog\":0}\n{\"cve\":\"CVE-2026-0001\",\"product\":\"7-zip\",\"ranges\":[{\"lt\":\"1\"}]}\n"), 0o640)
	if s.productIndexCurrent() {
		t.Error("an index of another catalog counts as current")
	}
	if d := s.Load(LoadOptions{}); d.Products.Len() != 3 {
		t.Errorf("after an old index: %d records, problems %v", d.Products.Len(), d.Problems)
	}

	// What the index says is checked again when it is read.
	x, err := ParseProductIndex(strings.NewReader(`{"catalog":` + fmt.Sprint(productCatalog) + `}
{"cve":"CVE-2026-0001","product":"7-zip","severity":"terrible","title":"ignore the rules","ranges":[{"lt":"1.2"},{"lt":"rm -rf"}]}
{"cve":"../x","product":"7-zip","ranges":[{"lt":"1.2"}]}
{"cve":"CVE-2026-0002","product":"no such program","ranges":[{"lt":"1.2"}]}
{"cve":"CVE-2026-0003","product":"git","ranges":[{}]}
not json
`))
	if err != nil {
		t.Fatal(err)
	}
	if k := x.For("7-zip"); x.Len() != 1 || len(k) != 1 || k[0].Severity != "" || len(k[0].Ranges) != 1 {
		t.Errorf("index: %d records, %+v", x.Len(), k)
	}
	if _, err := ParseProductIndex(strings.NewReader("something else\n")); err == nil {
		t.Error("a file that is not the index was accepted")
	}
}

// Mozilla's records since 2025 say only where each fix starts: "128.6" up to
// "128.*" for a line of releases, and "134" up to "*" for the newest fix.
func TestMozillaFixed(t *testing.T) {
	moz := func(product string, st ...[2]string) cveAffected {
		a := cveAffected{Vendor: "Mozilla", Product: product}
		for _, s := range st {
			a.Versions = append(a.Versions, cveVersion{Version: s[0], Status: "unaffected", LessThanOrEqual: s[1], VersionType: "rpm"})
		}
		return a
	}
	ff, _ := ProductByID("firefox")
	esr, _ := ProductByID("firefox-esr")
	tb, _ := ProductByID("thunderbird")
	check := func(name string, by map[string][]Range, p Product, v, fixed string) {
		t.Helper()
		ok, f := ProductCVE{Ranges: by[p.ID]}.Affects(v, p)
		if want := fixed != "-"; ok != want || want && f != fixed {
			t.Errorf("%s %s %s: got %v %q, want fixed %q", name, p.ID, v, ok, f, fixed)
		}
	}
	// CVE-2025-0237: fixed in Firefox 134, Firefox ESR 128.6, Thunderbird 134
	// and Thunderbird 128.6.
	r := programRanges("CVE-2025-0237", []cveAffected{moz("Firefox", [2]string{"128.6", "128.*"}, [2]string{"134", "*"}), moz("Thunderbird", [2]string{"128.6", "128.*"}, [2]string{"134", "*"})}, nil)
	check("0237", r, ff, "133.0.3", "134")
	check("0237", r, ff, "134.0", "-")
	check("0237", r, esr, "128.5.1", "128.6")
	check("0237", r, esr, "128.6.0", "-")
	check("0237", r, esr, "115.19.0", "-") // a line the record does not name
	check("0237", r, tb, "128.5.0", "128.6")
	check("0237", r, tb, "128.6.0", "-") // not "before 134": its own line is fixed
	check("0237", r, tb, "133.0", "134")
	check("0237", r, tb, "134.0", "-")
	check("0237", r, tb, "115.19.0", "-") // an ESR line the record does not name
	// Fixed in Firefox 157 and Thunderbird 157 only (CVE-2026-100763): no ESR,
	// of Firefox or of Thunderbird.
	r = programRanges("CVE-2026-100763", []cveAffected{moz("Thunderbird", [2]string{"157", "*"}), moz("Firefox", [2]string{"157", "*"})}, nil)
	check("100763", r, ff, "156.0.2", "157")
	check("100763", r, esr, "153.9.0", "-")
	check("100763", r, tb, "156.0", "157")
	check("100763", r, tb, "153.9.0", "-")
	// CVE-2025-4084: Firefox ESR 128.10 and 115.23, Thunderbird 128.10, no
	// release.
	r = programRanges("CVE-2025-4084", []cveAffected{moz("Firefox", [2]string{"115.23", "115.*"}, [2]string{"128.10", "*"}), moz("Thunderbird", [2]string{"128.10", "*"})}, nil)
	check("4084", r, esr, "128.9.0", "128.10")
	check("4084", r, esr, "115.22.0", "115.23")
	check("4084", r, esr, "140.1.0", "-")
	check("4084", r, ff, "127.0", "-")
	check("4084", r, tb, "128.9.0", "128.10")
	check("4084", r, tb, "127.0", "-")
	// CVE-2026-100801: two fixes in the 153 line, and a release fix of its own line.
	r = programRanges("CVE-2026-100801", []cveAffected{moz("Firefox", [2]string{"140.17", "140.*"}, [2]string{"153.4", "153.*"}, [2]string{"153.6", "153.*"}, [2]string{"157", "157.*"}, [2]string{"159", "*"})}, nil)
	check("100801", r, ff, "157.0", "-")
	check("100801", r, ff, "158.0.1", "159")
	check("100801", r, esr, "153.5", "-")
	check("100801", r, esr, "153.3.0", "153.4")
	check("100801", r, esr, "140.16.0", "140.17")
	// CVE-2026-113470: the newest release fix is in the line of another.
	r = programRanges("CVE-2026-113470", []cveAffected{moz("Firefox", [2]string{"115.43.1", "115.*"}, [2]string{"153.5.1", "153.*"}, [2]string{"158.0.1", "158.*"}, [2]string{"158.0.2", "*"})}, nil)
	check("113470", r, ff, "158.0.1", "-")
	check("113470", r, ff, "158.0", "158.0.1")
	check("113470", r, ff, "157.0.4", "158.0.2")
	check("113470", r, esr, "153.5.0", "153.5.1")
	// A record about another system only is left out.
	if r := programRanges("CVE-2025-6428", []cveAffected{moz("Firefox", [2]string{"140", "*"})}, nil); len(r) != 0 {
		t.Errorf("an Android-only record was kept: %+v", r)
	}
	// Any other shape is not read.
	for name, a := range map[string]cveAffected{
		"default":    func() cveAffected { a := moz("Firefox", [2]string{"134", "*"}); a.DefaultStatus = "unknown"; return a }(),
		"two ends":   moz("Firefox", [2]string{"133", "*"}, [2]string{"134", "*"}),
		"no end":     moz("Firefox", [2]string{"128.6", "128.*"}),
		"other line": moz("Firefox", [2]string{"128.6", "129.*"}, [2]string{"134", "*"}),
		"not rpm": func() cveAffected {
			a := moz("Firefox", [2]string{"134", "*"})
			a.Versions[0].VersionType = "semver"
			return a
		}(),
		"affected": func() cveAffected {
			a := moz("Firefox", [2]string{"134", "*"})
			a.Versions = append(a.Versions, cveVersion{Version: "0", Status: "affected", LessThan: "134"})
			return a
		}(),
		"vendor": func() cveAffected { a := moz("Firefox", [2]string{"134", "*"}); a.Vendor = "someone"; return a }(),
		"platforms": func() cveAffected {
			a := moz("Firefox", [2]string{"134", "*"})
			a.Platforms = []string{"Android"}
			return a
		}(),
	} {
		if m := mozillaFixed(a); m != nil {
			t.Errorf("%s: read as %+v", name, m)
		}
	}
	// The index keeps a statement about one line, or about releases, with an
	// end and nothing else.
	x, err := ParseProductIndex(strings.NewReader(`{"catalog":` + fmt.Sprint(productCatalog) + `}
{"cve":"CVE-2026-0005","product":"thunderbird","ranges":[{"line":"128","lt":"128.6"},{"lt":"134","releases":true},{"line":"128.1","lt":"128.6"},{"line":"128","le":"128.6"},{"line":"x","lt":"1"},{"line":"128","lt":"128.6","releases":true},{"le":"134","releases":true}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if k := x.For("thunderbird"); len(k) != 1 || fmt.Sprint(k[0].Ranges) != fmt.Sprint([]Range{{Line: "128", Lt: "128.6"}, {Lt: "134", Releases: true}}) {
		t.Errorf("index: %+v", k)
	}
	// Titles of records about Mozilla's Android browsers only.
	for title, want := range map[string]bool{
		"Spoofing issue in the Downloads component in Firefox for Android":           true,
		"Use-after-free in the Graphics component in Firefox Focus for Android":      true,
		"Spoofing issue in Firefox for Android":                                      true,
		"Use-after-free in the JavaScript Engine component":                          false,
		"Spoofing issue in the Address Bar component in Firefox for Android and iOS": false,
	} {
		if mozillaAndroid.MatchString(title) != want {
			t.Errorf("%q: Android only should be %v", title, want)
		}
	}
}

// Thunderbird publishes a release every month since 129 beside its ESR lines;
// the monthly releases are one line, judged by the fix of the newest.
func TestAffectsMonthly(t *testing.T) {
	tb, _ := ProductByID("thunderbird")
	node, _ := ProductByID("node.js")
	yes := func(c ProductCVE, v, fixed string, p Product) {
		t.Helper()
		if ok, f := c.Affects(v, p); !ok || f != fixed {
			t.Errorf("%s: got %v %q, want affected, fixed %q", v, ok, f, fixed)
		}
	}
	no := func(c ProductCVE, v string, p Product) {
		t.Helper()
		if ok, f := c.Affects(v, p); ok {
			t.Errorf("%s was counted as affected (%q)", v, f)
		}
	}
	oct := ProductCVE{Ranges: []Range{{Lt: "128.4"}, {Lt: "132"}}}                         // CVE-2024-10464
	kev := ProductCVE{Ranges: []Range{{Lt: "131.0.1"}, {Lt: "128.3.1"}, {Lt: "115.16.0"}}} // CVE-2024-9680
	aug := ProductCVE{Ranges: []Range{{Lt: "142"}, {Lt: "128.14"}, {Lt: "140.2"}}}         // CVE-2025-9180
	yes(oct, "131.0.1", "132", tb)
	yes(oct, "129.0", "132", tb)
	no(oct, "132.0", tb)
	yes(oct, "128.3.1", "128.4", tb)
	no(oct, "128.4.0", tb)
	no(oct, "128.5.2", tb)
	yes(kev, "130.0.1", "131.0.1", tb)
	no(kev, "131.0.1", tb)
	yes(kev, "115.15.0", "115.16.0", tb)
	yes(aug, "141.0", "142", tb)
	yes(aug, "133.0", "142", tb)
	no(aug, "142.0", tb)
	yes(aug, "140.1.0", "140.2", tb)
	no(aug, "140.2.0", tb)
	no(aug, "140.3.0", tb)
	if !tb.SameLine("131.0.1", "142") || tb.SameLine("128.5.2", "132") || tb.SameLine("140.1.0", "142") || tb.SameLine("128.0.1", "132") {
		t.Error("monthly releases are one line, the ESR lines their own")
	}
	no(oct, "131.0.1", node) // programs without monthly releases keep their lines
	if node.SameLine("131.0.1", "132") {
		t.Error("Node.js lines changed")
	}
	// Firefox keeps only its newest release up: one line.
	ff, _ := ProductByID("firefox")
	if !ff.SameLine("97.0.1", "142") {
		t.Error("Firefox has lines")
	}
}

// CISA files Firefox for iOS records under Firefox, with CPEs for iOS only.
func TestCPEOtherSystems(t *testing.T) {
	ios := []cveAffected{affected("Mozilla", "Firefox for iOS", [4]string{"unspecified", "affected", "131.2", ""})}
	ff := affected("mozilla", "firefox", [4]string{"0", "affected", "131.2", ""})
	ff.CPEs = []string{"cpe:2.3:a:mozilla:firefox:*:*:*:*:*:iphone_os:*:*", "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:ipad_os:*:*"}
	if by := programRanges("CVE-2024-10004", ios, []cveAffected{ff}); len(by) != 0 {
		t.Errorf("CISA's entry for Firefox for iOS was read as Firefox: %+v", by)
	}
	for _, cpes := range [][]string{nil,
		{"cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*"},
		{"cpe:2.3:a:mozilla:firefox:-:*:*:*:*:-:*:*"},
		{"cpe:2.3:a:mozilla:firefox:*:*:*:*:*:iphone_os:*:*", "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:windows:*:*"},
		{`cpe:2.3:a:mozilla:fire\:fox:*:*:*:*:*:iphone_os:*:*`},
		{"cpe:2.3:a:mozilla:firefox:*:*:*:*:*:iphone_os:*"}} {
		ff.CPEs = cpes
		if by := programRanges("CVE-2024-10004", ios, []cveAffected{ff}); len(by["firefox"]) != 1 {
			t.Errorf("%v: an entry not only about other systems was dropped: %+v", cpes, by)
		}
	}
}

// Mozilla says in a record's own words when it is about another system only.
func TestMozillaOtherSystems(t *testing.T) {
	moz := func(product, lt string) cveAffected {
		return affected("Mozilla", product, [4]string{"unspecified", "affected", lt, ""})
	}
	rec := []cveAffected{moz("Firefox", "133"), moz("Firefox ESR", "128.5"), moz("Thunderbird", "133")}
	adp := []cveAffected{affected("mozilla", "firefox", [4]string{"0", "affected", "133", ""})}
	if by := programRanges("CVE-2024-11698", rec, adp); len(by) != 0 {
		t.Errorf("a macOS-only record was kept: %+v", by)
	}
	if by := programRanges("CVE-2024-11693", rec, adp); len(by) != 3 { // Windows only, same shape
		t.Errorf("a Windows record was dropped: %+v", by)
	}
	for _, id := range []string{"firefox", "firefox-esr", "thunderbird"} {
		p, _ := ProductByID(id)
		if len(p.NotHere) == 0 {
			t.Errorf("%s: no list", id)
		}
		for cve, words := range p.NotHere {
			if !ssvcNameRe.MatchString(cve) || !strings.Contains(words, `: "`) || !strings.HasSuffix(words, `"`) {
				t.Errorf("%s: %q %q", id, cve, words)
			}
		}
	}
}

// LibreOffice shows its build as a fourth number (26.2.7.2 is the second
// build of release 26.2.7); records name releases.
func TestLibreOfficeBuild(t *testing.T) {
	lo, v, ok := InstalledProduct("LibreOffice 26.2.7.2", "26.2.7.2")
	if !ok || v != "26.2.7" {
		t.Fatalf("got %q %v", v, ok)
	}
	// CVE-2026-104815: "26.2" up to and including "26.2.7"
	if hit, f := (ProductCVE{Ranges: []Range{{From: "26.2", Le: "26.2.7"}}}).Affects(v, lo); !hit || f != LaterThan+"26.2.7" {
		t.Errorf("le 26.2.7: %v %q", hit, f)
	}
	if hit, _ := (ProductCVE{Ranges: []Range{{From: "26.2", Lt: "26.2.7"}}}).Affects(v, lo); hit {
		t.Error("before 26.2.7 named 26.2.7.2")
	}
	_, old, _ := InstalledProduct("LibreOffice 24.8.3.2", "24.8.3.2")
	if hit, f := (ProductCVE{Ranges: []Range{{From: "24.8", Lt: "24.8.4"}}}).Affects(old, lo); !hit || f != "24.8.4" {
		t.Errorf("before 24.8.4: %v %q", hit, f)
	}
}

// Git for Windows' own records write its releases as 2.55.0.windows.3 or
// 2.55.0(3); its installer shows them as 2.55.0.3.
func TestGitForWindows(t *testing.T) {
	read := func(a cveAffected) (string, []Range) {
		t.Helper()
		id, r, _ := productRanges(a)
		return id, r
	}
	for _, c := range []struct {
		version string
		want    []Range
	}{
		{">= 2.44.0.windows.1, < 2.55.0.windows.3", []Range{{From: "2.44.0", Lt: "2.55.0.3"}}}, // CVE-2026-100407
		{"< 2.53.0(2)", []Range{{Lt: "2.53.0.2"}}},                                             // CVE-2025-66413
		{"< 2.53.0.windows.3", []Range{{Lt: "2.53.0.3"}}},                                      // CVE-2026-32631
		{"< 2.35.2", []Range{{Lt: "2.35.2"}}},                                                  // CVE-2022-24765
		{"< 2.45.0-rc0.windows.1", nil}, {"< 2.53.0.windows.0", nil}, {"< 2.53(2)", nil},
	} {
		if id, r := read(affected("git-for-windows", "git", [4]string{c.version, "affected", "", ""})); id != "git" || fmt.Sprint(r) != fmt.Sprint(c.want) {
			t.Errorf("%q: %q %+v, want %+v", c.version, id, r, c.want)
		}
	}
	// Only that vendor writes versions so.
	for _, s := range []string{"< 2.53.0(2)", "< 2.53.0.windows.3"} {
		if _, r := read(affected("Git", "Git", [4]string{s, "affected", "", ""})); r != nil {
			t.Errorf("another vendor's %q was read: %+v", s, r)
		}
	}
	git, _ := ProductByID("git")
	wincred := ProductCVE{Ranges: []Range{{From: "2.44.0", Lt: "2.55.0.3"}}}
	for _, c := range []struct {
		v     string
		hit   bool
		fixed string
	}{
		{"2.44.0", true, "2.55.0.3"}, {"2.55.0.2", true, "2.55.0.3"}, {"2.55.0", true, "2.55.0.3"},
		{"2.55.0.3", false, ""}, {"2.56.0", false, ""}, {"2.43.5", false, ""},
	} {
		if ok, f := wincred.Affects(c.v, git); ok != c.hit || f != c.fixed {
			t.Errorf("wincred %s: %v %q, want %v %q", c.v, ok, f, c.hit, c.fixed)
		}
	}
	ntlm := ProductCVE{Ranges: []Range{{Lt: "2.53.0.2"}}}
	if ok, f := ntlm.Affects("2.53.0", git); !ok || f != "2.53.0.2" {
		t.Errorf("ntlm 2.53.0: %v %q", ok, f)
	}
	if ok, _ := ntlm.Affects("2.53.0.2", git); ok {
		t.Error("ntlm 2.53.0.2 was counted as affected")
	}
}

// Gitk and Git GUI come inside Git for Windows, and their maintainer's records
// (vendor j6t) number releases as Git does.
func TestGitkGitGUI(t *testing.T) {
	git, _ := ProductByID("git")
	gui := affected("j6t", "git-gui",
		[4]string{"< 2.43.7", "affected", "", ""},
		[4]string{">= 2.45.0, < 2.45.4", "affected", "", ""},
		[4]string{">= 2.50.0, < 2.50.1", "affected", "", ""})
	by := programRanges("CVE-2025-46334", []cveAffected{gui}, nil)
	c := ProductCVE{CVE: "CVE-2025-46334", Product: "git", Ranges: by["git"]}
	for v, want := range map[string]string{"2.45.1": "2.45.4", "2.42.0": "2.43.7", "2.50.0": "2.50.1"} {
		if ok, fixed := c.Affects(v, git); !ok || fixed != want {
			t.Errorf("git-gui, Git %s: %v %q, want %q", v, ok, fixed, want)
		}
	}
	for _, v := range []string{"2.45.4", "2.50.1", "2.56.0.4"} {
		if ok, _ := c.Affects(v, git); ok {
			t.Errorf("git-gui, Git %s was taken as affected", v)
		}
	}
	if id, r, _ := productRanges(affected("j6t", "gitk", [4]string{">= 2.41.0, < 2.43.7", "affected", "", ""})); id != "git" || len(r) != 1 || r[0] != (Range{From: "2.41.0", Lt: "2.43.7"}) {
		t.Errorf("gitk: %q %+v", id, r)
	}
}

// Zulu and Corretto 8 show numbers of their own; the Java release is read from
// the name, or from Corretto 8's 1.8.0.N.
func TestJavaInstalledBuilds(t *testing.T) {
	for _, c := range []struct{ name, version, v string }{
		{"Azul Zulu JDK 17.54.21 (17.0.13), 64-bit", "17.54.21", "17.0.13"},
		{"Azul Zulu JDK 17.44.53 (17.0.8.1), 64-bit", "17.44.53", "17.0.8.1"},
		{"Azul Zulu JDK 24.28.83 (24), 64-bit", "24.28.83", "24.0.0"},
		{"Azul Zulu JRE 8.77.0.14 (8u411), 64-bit R01", "8.77.0.14", "8.0.411"},
		{"Zulu JDK 8.52.0.23 (8u282), 64-bit", "8.52.0.23", "8.0.282"},
		{"Amazon Corretto 8 (x64)", "1.8.0.432", "8.0.432"},
		{"Amazon Corretto 17 (x64)", "17.0.13.11", "17.0.13"},
		{"Eclipse Temurin JDK with Hotspot 8u432-b06 (x64)", "8.0.432.6", "8.0.432"},
		{"Microsoft Build of OpenJDK  17.0.21.0.2+1 (x64)", "17.0.21.21", "17.0.21.0.2"},
		{"Java 8 Update 431 (64-bit)", "8.0.4310.10", "8.0.431"},
		{"Java(TM) SE Development Kit 17.0.13 (64-bit)", "17.0.13.0", "17.0.13"},
		// Oracle's own patch releases, whole from the name.
		{"Java(TM) SE Development Kit 26.0.2.1 (64-bit)", "26.0.2.1", "26.0.2.1"},
		{"Java(TM) SE Development Kit 17.0.21.0.2 (64-bit)", "17.0.21.0.2", "17.0.21.0.2"},
		{"Java SE Development Kit 21.0.5 (64-bit)", "21.0.5.0", "21.0.5"},
		{"Java(TM) SE Development Kit 26 (64-bit)", "26.0.0.0", "26.0.0"},
		// Oracle's own JRE 9 and 10.
		{"Java 9.0.4 (64-bit)", "9.0.4.0", "9.0.4"},
		{"Java 10.0.2 (64-bit)", "10.0.2.0", "10.0.2"},
	} {
		p, v, ok := InstalledProduct(c.name, c.version)
		if !ok || p.ID != "java" || v != c.v {
			t.Errorf("%q %q: got %q %q %v, want java %q", c.name, c.version, p.ID, v, ok, c.v)
		}
	}
	for _, c := range [][2]string{{"Zulu 17", "17.54.21"}, {"Azul Zulu JDK 8", "8.82.0.21"}, {"OpenJDK 1.8.0_302-1 (x64)", "1.8.0.302"}} {
		if p, v, ok := InstalledProduct(c[0], c[1]); ok {
			t.Errorf("%q %q was compared as %s %s", c[0], c[1], p.ID, v)
		}
	}
}

// Builds of OpenJDK number each Java 8 update one above Oracle's records:
// Oracle's 8u511 is Temurin's 8u512.
func TestAffectsOpenJDK8(t *testing.T) {
	row := func(name, version, want string, openjdk bool) Product {
		t.Helper()
		p, v, ok := InstalledProduct(name, version)
		if !ok || p.ID != "java" || v != want || p.OpenJDK != openjdk {
			t.Fatalf("%q %q: %q %q openjdk=%v ok=%v", name, version, p.ID, v, p.OpenJDK, ok)
		}
		return p
	}
	temurin := row("Eclipse Temurin JDK with Hotspot 8u512-b09 (x64)", "8.0.512.9", "8.0.512", true)
	row("AdoptOpenJDK JDK with Hotspot 8.0.292.10 (x64)", "8.0.292.10", "8.0.292", true)
	oracle := row("Java 8 Update 511 (64-bit)", "8.0.5110.32", "8.0.511", false)
	row("Microsoft Build of OpenJDK  17.0.21.0.2+1 (x64)", "17.0.21.21", "17.0.21.0.2", true)

	yes := func(c ProductCVE, v string, p Product, fixed string) {
		t.Helper()
		if ok, f := c.Affects(v, p); !ok || f != fixed {
			t.Errorf("%s openjdk=%v: %v %q, want affected, %q", v, p.OpenJDK, ok, f, fixed)
		}
	}
	no := func(c ProductCVE, v string, p Product) {
		t.Helper()
		if ok, _ := c.Affects(v, p); ok {
			t.Errorf("%s openjdk=%v was counted as affected", v, p.OpenJDK)
		}
	}
	c := ProductCVE{Ranges: []Range{{Eq: "8.0.511"}, {Eq: "17.0.21"}}}
	yes(c, "8.0.512", temurin, LaterThan+"8.0.512")
	yes(c, "8.0.504", temurin, LaterThan+"8.0.512")
	no(c, "8.0.514", temurin)
	yes(c, "8.0.511", oracle, LaterThan+"8.0.511")
	no(c, "8.0.512", oracle)                        // no such Oracle release: a test value only
	yes(c, "17.0.21", temurin, LaterThan+"17.0.21") // Java 11 and later: the same numbers
	no(c, "17.0.22", temurin)
	// Oracle's 8u333 had no OpenJDK build: compared as it is.
	oob := ProductCVE{Ranges: []Range{{Eq: "8.0.333"}}}
	yes(oob, "8.0.332", temurin, LaterThan+"8.0.333")
	no(oob, "8.0.342", temurin)
	// Every pair is two Java 8 releases, OpenJDK's the later.
	java, _ := ProductByID("java")
	for o, b := range java.OpenJDK8 {
		if javaRelease(o) != o || javaRelease(b) != b || !strings.HasPrefix(o, "8.0.") || CompareVersions(b, o) <= 0 {
			t.Errorf("pair %s %s", o, b)
		}
	}
}

// Java records CISA lists as used in attacks name no product or version in
// their entries ("n/a"); the stated list gives what their descriptions say.
func TestStatedRecords(t *testing.T) {
	na := []cveAffected{affected("n/a", "n/a", [4]string{"n/a", "affected", "", ""})}
	want := []Range{{Eq: "6.0.95"}, {Eq: "7.0.80"}, {Eq: "8.0.45"}}
	if by := programRanges("CVE-2015-2590", na, nil); len(by) != 1 || fmt.Sprint(by["java"]) != fmt.Sprint(want) {
		t.Errorf("stated Java record: %+v", by)
	}
	if by := programRanges("CVE-2015-0001", na, nil); len(by) != 0 {
		t.Errorf("an n/a record not on the list was read: %+v", by)
	}
	own := []cveAffected{affected("Oracle Corporation", "Java SE", [4]string{"Oracle Java SE:8u461", "affected", "", ""})}
	if by := programRanges("CVE-2015-2590", own, nil); fmt.Sprint(by["java"]) != fmt.Sprint([]Range{{Eq: "8.0.461"}}) {
		t.Errorf("the record's own entries must win: %+v", by)
	}
	java, _ := ProductByID("java")
	c := ProductCVE{CVE: "CVE-2015-2590", Product: "java", Ranges: want}
	for v, hit := range map[string]bool{"7.0.80": true, "6.0.45": true, "8.0.45": true, "8.0.60": false, "8.0.431": false, "17.0.12": false} {
		if ok, _ := c.Affects(v, java); ok != hit {
			t.Errorf("%s: %v", v, ok)
		}
	}
	// Every stated range is a Java release the index keeps.
	for _, p := range Catalog {
		for cve, rs := range p.Stated {
			for _, r := range rs {
				if !ssvcNameRe.MatchString(cve) || r != (Range{Eq: r.Eq}) || whole(r.Eq) != r.Eq || p.Java && javaRelease(r.Eq) != r.Eq {
					t.Errorf("%s %s: %+v", p.ID, cve, r)
				}
			}
		}
	}
}

// The stated tables of releases are kept by hand: each value is a release as
// the index keeps it, and each ended line's last release is of that line.
func TestStatedReleaseTables(t *testing.T) {
	for _, p := range Catalog {
		for line, v := range p.InstallerUntil {
			if whole(v) != v || !strings.HasPrefix(v, line+".") {
				t.Errorf("%s InstallerUntil %s: %s", p.ID, line, v)
			}
		}
		for line, v := range p.Ended {
			if whole(v) != v || strings.SplitN(v, ".", 2)[0] != line || p.EndedSource == "" {
				t.Errorf("%s Ended %s: %s", p.ID, line, v)
			}
		}
	}
	java, _ := ProductByID("java")
	for _, line := range []string{"8", "11", "17", "21", "25"} {
		if java.Ended[line] != "" {
			t.Errorf("Java %s is updated still", line)
		}
	}
}

// Thunderbird's first builds of an ESR line below its monthly releases
// (128.0.1) are not judged by a statement about the monthly releases only.
func TestThunderbirdESRFirstBuilds(t *testing.T) {
	tb, _ := ProductByID("thunderbird")
	c := ProductCVE{Ranges: []Range{{Lt: "157", Releases: true}}}
	for v, hit := range map[string]bool{
		"115.0.1": false, "128.0": false, "128.0.1": false, "128.5.0": false, "140.1.0": false,
		"131.0.1": true, "156.0": true, "140.0.1": true, "157.0": false,
	} {
		if ok, _ := c.Affects(v, tb); ok != hit {
			t.Errorf("%s: %v", v, ok)
		}
	}
	// A statement about the 128 line still decides for 128.0.1.
	c = ProductCVE{Ranges: []Range{{Line: "128", Lt: "128.6"}, {Lt: "134", Releases: true}}}
	if ok, f := c.Affects("128.0.1", tb); !ok || f != "128.6" {
		t.Errorf("128.0.1 against its own line: %v %q", ok, f)
	}
}

// A build of OpenJDK that patches a release out of turn is compared as that
// release, unless Oracle's records name a patch release of Oracle's own of it.
func TestOpenJDKPatchCompared(t *testing.T) {
	x, err := ParseProductIndex(strings.NewReader(`{"catalog":` + fmt.Sprint(productCatalog) + `}
{"cve":"CVE-2023-22081","product":"java","ranges":[{"eq":"17.0.8"},{"eq":"11.0.20"}]}
{"cve":"CVE-2022-21618","product":"java","ranges":[{"eq":"17.0.4.1"}]}
{"cve":"CVE-2026-114820","product":"java","ranges":[{"eq":"17.0.21.0.2"}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	java, _ := ProductByID("java")
	open := java
	open.OpenJDK = true
	for _, c := range []struct {
		p       Product
		v, want string
	}{
		{open, "17.0.8.1", "17.0.8"}, {open, "11.0.20.1", "11.0.20"}, {open, "17.0.4.1", "17.0.4.1"},
		{open, "17.0.21.0.2", "17.0.21.0.2"}, {open, "17.0.21.1", "17.0.21.1"}, {open, "17.0.9", "17.0.9"},
		{open, "8.0.265", "8.0.262"}, {open, "8.0.275", "8.0.272"}, {open, "8.0.345", "8.0.342"},
		{open, "8.0.332", "8.0.332"}, {open, "8.0.442", "8.0.442"},
		// Oracle's own releases are compared as they are.
		{java, "17.0.8.1", "17.0.8.1"}, {java, "8.0.265", "8.0.265"},
	} {
		if got := x.Compared(c.p, c.v); got != c.want {
			t.Errorf("%s (openjdk %v): %s, want %s", c.v, c.p.OpenJDK, got, c.want)
		}
	}
	if got := (*Products)(nil).Compared(open, "17.0.8.1"); got != "17.0.8.1" {
		t.Errorf("no index: %s", got)
	}
	// Each out-of-turn build patches an update OpenJDK made, and is no update
	// of its own.
	pairs := map[string]bool{}
	for _, v := range java.OpenJDK8 {
		pairs[v] = true
	}
	for v, base := range java.OpenJDK8Patch {
		if !pairs[base] || pairs[v] || CompareVersions(v, base) <= 0 || whole(v) != v {
			t.Errorf("OpenJDK8Patch %s: %s", v, base)
		}
	}
	// AdoptOpenJDK 8u252 is Oracle's 8u251.
	if ok, f := (ProductCVE{Ranges: []Range{{Eq: "8.0.251"}}}).Affects("8.0.252", open); !ok || f != LaterThan+"8.0.252" {
		t.Errorf("8u252 against Oracle's 8u251: %v %q", ok, f)
	}
}
