package feeds

import (
	"fmt"
	"testing"
)

func isAffected(t *testing.T, c ProductCVE, p Product, v, fixed string) {
	t.Helper()
	if ok, f := c.Affects(v, p); !ok || f != fixed {
		t.Errorf("%s %s: got %v %q, want affected, fixed %q", p.ID, v, ok, f, fixed)
	}
}

func notAffected(t *testing.T, c ProductCVE, p Product, vs ...string) {
	t.Helper()
	for _, v := range vs {
		if ok, _ := c.Affects(v, p); ok {
			t.Errorf("%s %s was counted as affected", p.ID, v)
		}
	}
}

func read(a cveAffected) []Range {
	_, r, _ := productRanges(a)
	return r
}

// The names makers and their CNAs give the same program.
func TestRecordNames(t *testing.T) {
	// ESET's record of CVE-2025-8088 (in CISA's list of exploited ones)
	// names WinRAR's publisher, win.rar GmbH.
	id, r, _ := productRanges(cveAffected{Vendor: "win.rar GmbH", Product: "WinRAR", DefaultStatus: "unknown", Platforms: []string{"Windows"},
		Versions: []cveVersion{{Version: "0", Status: "affected", LessThanOrEqual: "7.12", VersionType: "custom"}}})
	if id != "winrar" || len(r) != 1 || r[0] != (Range{Le: "7.12"}) {
		t.Errorf("win.rar GmbH: %q %+v", id, r)
	}
	for _, n := range [][2]string{{"mcmilk", "7-Zip"}, {"ipavlov", "7-Zip"}, {"7-zip", "7zip"}} {
		if id, _, _ := productRanges(affected(n[0], n[1], [4]string{"< 25.0.0", "affected", "", ""})); id != "7-zip" {
			t.Errorf("%v: %q", n, id)
		}
	}
	if id, _, _ := productRanges(affected("Notepad++ Project", "Notepad++", [4]string{"8.9.3", "affected", "", ""})); id != "notepad++" {
		t.Errorf("Notepad++ Project: %q", id)
	}
	for _, n := range [][2]string{{"p7zip", "p7zip"}, {"py7zr", "py7zr"}} {
		if id, _, _ := productRanges(affected(n[0], n[1], [4]string{"< 25.0.0", "affected", "", ""})); id != "" {
			t.Errorf("%v was taken for %s", n, id)
		}
	}
}

// Records whose own words, or the maker's, limit them to other systems.
func TestRecordsAboutOtherSystems(t *testing.T) {
	lo := []cveAffected{affected("The Document Foundation", "LibreOffice", [4]string{"7.5", "affected", "7.5.9", ""}), affected("The Document Foundation", "LibreOffice", [4]string{"7.6", "affected", "7.6.3", ""})}
	if by := programRanges("CVE-2023-6185", lo, nil); len(by) != 0 {
		t.Errorf("a GStreamer (Linux only) LibreOffice record was kept: %+v", by)
	}
	if by := programRanges("CVE-2024-3044", lo, nil); len(by["libreoffice"]) != 2 {
		t.Errorf("another LibreOffice record was dropped: %+v", by)
	}
	vb := []cveAffected{affected("Oracle Corporation", "VM VirtualBox", [4]string{"0", "affected", "7.0.16", ""})}
	for _, id := range []string{"CVE-2020-14711", "CVE-2021-2443", "CVE-2021-35538", "CVE-2024-21103", "CVE-2024-21116", "CVE-2024-21161"} {
		if by := programRanges(id, vb, nil); len(by) != 0 {
			t.Errorf("%s, which Oracle limits to other hosts than Windows, was kept: %+v", id, by)
		}
	}
	if by := programRanges("CVE-2024-21111", vb, nil); len(by["virtualbox"]) != 1 {
		t.Errorf("a VirtualBox record about Windows hosts was dropped: %+v", by)
	}
	// CISA's entry for the Linux and UNIX one names WinRAR with no platform.
	rar := []cveAffected{affected("rarlab", "winrar", [4]string{"0", "affected", "", "6.24"})}
	if by := programRanges("CVE-2024-33899", nil, rar); len(by) != 0 {
		t.Errorf("a Linux and UNIX only record was kept: %+v", by)
	}
	if by := programRanges("CVE-2024-36052", nil, rar); len(by["winrar"]) != 1 || by["winrar"][0] != (Range{Le: "6.24"}) {
		t.Errorf("the same entry in another WinRAR record was dropped: %+v", by)
	}
}

// "< 24.8.4" in lessThan says again what the field says.
func TestLessThanWithItsSign(t *testing.T) {
	lo := cveAffected{Vendor: "The Document Foundation", Product: "LibreOffice", Versions: []cveVersion{
		{Version: "24.8", Status: "affected", LessThan: "< 24.8.4", VersionType: "24.8 series"},
		{Version: "25.2", Status: "affected", LessThan: "<25.2.1", VersionType: "25.2 series"},
		{Version: "25.8", Status: "affected", LessThan: "<= 25.8.7", VersionType: "25.8 series"},
		{Version: "26.2", Status: "affected", LessThan: "<", VersionType: "26.2 series"},
	}}
	if r := read(lo); fmt.Sprint(r) != fmt.Sprint([]Range{{From: "24.8", Lt: "24.8.4"}, {From: "25.2", Lt: "25.2.1"}}) {
		t.Errorf("libreoffice: %+v", r)
	}
	lop, _ := ProductByID("libreoffice")
	tdf := ProductCVE{Ranges: read(lo)}
	isAffected(t, tdf, lop, "24.8.3.2", "24.8.4")
	notAffected(t, tdf, lop, "24.8.4.2", "24.2.7.2", "25.2.1.2")
}

// A prerelease start (">= 2.44.0-rc0") is read as the release it comes
// before; a prerelease anywhere it would not be exact is not read.
func TestPrereleaseInExpressions(t *testing.T) {
	g := affected("git", "git", [4]string{"< 2.43.7", "affected", "", ""}, [4]string{">= 2.45.0-rc0, < 2.45.4", "affected", "", ""}, [4]string{">= 2.50.0-rc0, < 2.50.1", "affected", "", ""})
	want := []Range{{Lt: "2.43.7"}, {From: "2.45.0", Lt: "2.45.4"}, {From: "2.50.0", Lt: "2.50.1"}}
	if r := read(g); fmt.Sprint(r) != fmt.Sprint(want) {
		t.Errorf("git expression: %+v, want %+v", r, want)
	}
	gp, _ := ProductByID("git")
	c := ProductCVE{Ranges: want}
	for v, fixed := range map[string]string{"2.45.1": "2.45.4", "2.50.0": "2.50.1", "2.50.0.2": "2.50.1", "2.43.6": "2.43.7"} {
		isAffected(t, c, gp, v, fixed)
	}
	notAffected(t, c, gp, "2.45.4", "2.50.1", "2.44.0", "2.51.0")
	for _, s := range []string{">= 2.44.0-rc0, <= 2.44.4-rc1", "= 2.44.0-rc0", "2.44.0-rc0", ">= 2.44.0-rc0", "< 2.44.0.windows.1", ">= 2.44.0-dev, < 2.44.4"} {
		if r, ok := versionExpr(s); ok {
			t.Errorf("%q was read: %+v", s, r)
		}
	}
}

// Two plain releases "X before X" name nothing, so the maker has said
// nothing readable and CISA's entry is read; prereleases only still mean no
// release at all.
func TestEmptyRangeOfReleases(t *testing.T) {
	cna := []cveAffected{affected("Google", "Chrome", [4]string{"120.0.6099.224", "affected", "120.0.6099.224", ""})}
	adp := []cveAffected{affected("google", "chrome", [4]string{"0", "affected", "120.0.6099.224", ""})}
	if by := programRanges("CVE-2024-0519", cna, adp); fmt.Sprint(by["chrome"]) != fmt.Sprint([]Range{{Lt: "120.0.6099.224"}}) {
		t.Errorf("chrome: %+v", by)
	}
	py := []cveAffected{{Vendor: "Python Software Foundation", Product: "CPython", Versions: []cveVersion{{Version: "3.16.0a1", Status: "affected", LessThan: "3.16.0", VersionType: "python"}}}}
	if by := programRanges("CVE-2026-0001", py, []cveAffected{affected("python_software_foundation", "cpython", [4]string{"0", "affected", "", "3.16.0"})}); len(by) != 0 {
		t.Errorf("prereleases only let CISA's entry in: %+v", by)
	}
}

// Java: patch numbers count; the Enterprise Performance Pack is another
// edition.
func TestJavaRecords(t *testing.T) {
	jv, _ := ProductByID("java")
	_, r, _ := productRanges(affected("Oracle Corporation", "Oracle Java SE",
		[4]string{"Oracle Java SE:8u511b33-perf", "affected", "", ""},
		[4]string{"Oracle Java SE:17.0.21.0.3", "affected", "", ""},
		[4]string{"Oracle Java SE:21.0.13.0.3", "affected", "", ""},
		[4]string{"Oracle Java SE:25.0.5.0.3", "affected", "", ""}))
	if want := []Range{{Eq: "17.0.21.0.3"}, {Eq: "21.0.13.0.3"}, {Eq: "25.0.5.0.3"}}; fmt.Sprint(r) != fmt.Sprint(want) {
		t.Errorf("java patch releases: %+v", r)
	}
	if j := javaRelease("Oracle GraalVM Enterprise Edition:21.3.20.0.2"); j != "" {
		t.Errorf("GraalVM: %q", j)
	}
	if j := javaRelease("21.3.20.0.2"); j != "" {
		t.Errorf("a GraalVM number without its label: %q", j)
	}
	if j := javaRelease("11.0.32.1"); j != "11.0.32.1" {
		t.Errorf("11.0.32.1: %q", j)
	}
	patch := ProductCVE{Ranges: []Range{{Eq: "17.0.21.0.3"}}}
	isAffected(t, patch, jv, "17.0.21.0.2", LaterThan+"17.0.21.0.3")
	isAffected(t, patch, jv, "17.0.21", LaterThan+"17.0.21.0.3")
	notAffected(t, patch, jv, "17.0.21.1", "17.0.22")
	older := ProductCVE{Ranges: []Range{{Eq: "17.0.20.1"}}}
	notAffected(t, older, jv, "17.0.21")
	isAffected(t, older, jv, "17.0.20.1", LaterThan+"17.0.20.1")

	_, perf, said := productRanges(affected("Oracle Corporation", "Oracle Java SE",
		[4]string{"Oracle Java SE:8u431-perf", "affected", "", ""},
		[4]string{"Oracle Java SE:11.0.25", "affected", "", ""},
		[4]string{"Oracle Java SE:17.0.13", "affected", "", ""},
		[4]string{"Oracle Java SE:21.0.5", "affected", "", ""},
		[4]string{"Oracle Java SE:23.0.1", "affected", "", ""},
		[4]string{"Oracle GraalVM for JDK:17.0.13", "affected", "", ""},
		[4]string{"Oracle GraalVM Enterprise Edition:21.3.12", "affected", "", ""}))
	if want := []Range{{Eq: "11.0.25"}, {Eq: "17.0.13"}, {Eq: "21.0.5"}, {Eq: "23.0.1"}}; !said || fmt.Sprint(perf) != fmt.Sprint(want) {
		t.Errorf("java perf: %+v %v, want %+v", perf, said, want)
	}
	c := ProductCVE{CVE: "CVE-2025-21502", Ranges: perf}
	notAffected(t, c, jv, "8.0.431")
	if ok, _ := c.Affects("17.0.13", jv); !ok {
		t.Errorf("17.0.13 was not counted")
	}
	for _, vs := range [][2]string{{"8u511b33", "8u511b33-perf"}, {"8u511-b32", "8u511-perf-b32"}, {"Oracle Java SE:8u341", "Oracle Java SE:8u345-perf"}} {
		_, r, _ := productRanges(affected("Oracle Corporation", "Oracle Java SE", [4]string{vs[0], "affected", "", ""}, [4]string{vs[1], "affected", "", ""}))
		if len(r) != 1 || r[0].Eq == "" || r[0].Eq != javaRelease(vs[0]) {
			t.Errorf("java %v: %+v", vs, r)
		}
	}
}

// The Chrome CNA's one sentence says what its "X before X" means.
func TestChromeSentence(t *testing.T) {
	const x = "120.0.6099.224"
	entry := func(assigner, text, version string) cveAffected {
		a := affected("Google", "Chrome", [4]string{version, "affected", version, ""})
		a.assigner, a.text = assigner, text
		return a
	}
	// CISA's entry ends elsewhere, so a case not read shows it was not.
	adp := []cveAffected{affected("google", "chrome", [4]string{"0", "affected", "120.0.6099.999", ""})}
	before, cisa := fmt.Sprint([]Range{{Lt: x}}), fmt.Sprint([]Range{{Lt: "120.0.6099.999"}})
	for _, c := range []struct{ name, assigner, text, version, want string }{
		{"no system", "Chrome", "Out of bounds memory access in V8 in Google Chrome prior to " + x + " allowed a remote attacker", x, before},
		{"Windows", "Chrome", "Inappropriate implementation in Mojo in Google Chrome on Windows prior to " + x + " allowed a remote attacker", x, before},
		{"on on Windows", "Chrome", "Use after free in Ozone in Google Chrome on on Windows prior to " + x + ". (Chromium security severity: High)", x, before},
		{"two products", "Chrome", "Heap buffer overflow in libwebp in Google Chrome prior to " + x + " and libwebp 1.3.2 allowed", x, before},
		{"Desktop", "Chrome", "Use after free in Media in Google Chrome on Desktop prior to " + x + " allowed", x, before},
		{"list with Windows", "Chrome", "Race in Updater in Google Chrome on Linux, Mac, Windows, ChromeOS prior to " + x + " allowed", x, before},
		{"list without space", "Chrome", "Race in Updater in Google Chrome on Mac,Windows prior to " + x + " allowed", x, before},
		// Other systems only: said, nothing read, and CISA's entry is not used.
		{"Mac", "Chrome", "Out of bounds memory access in ANGLE in Google Chrome on Mac prior to " + x + " allowed", x, "[]"},
		{"Android", "Chrome", "Use after free in Navigation in Google Chrome on on Android prior to " + x + " allowed", x, "[]"},
		{"Linux and ChromeOS", "Chrome", "Use after free in Ash in Google Chrome on Linux and ChromeOS prior to " + x + " allowed", x, "[]"},
		{"Lacros", "Chrome", "Use after free in Lacros in Google Chrome on Lacros prior to " + x + " allowed", x, "[]"},
		// Not read, so CISA's entry is.
		{"no system after on", "Chrome", "Use after free in V8 in Google Chrome on prior to " + x + " allowed", x, cisa},
		{"other version", "Chrome", "Out of bounds read in Updater in Google Chrome prior to 1.3.36.351 allowed", x, cisa},
		{"other CNA", "VulnCheck", "Out of bounds memory access in V8 in Google Chrome prior to " + x + " allowed", x, cisa},
		{"named twice", "Chrome", "Google Chrome: out of bounds memory access in V8 in Google Chrome prior to " + x + " allowed", x, cisa},
		{"unknown system", "Chrome", "Use after free in V8 in Google Chrome on Fuchsia prior to " + x + " allowed", x, cisa},
	} {
		got := programRanges("CVE-2024-0519", []cveAffected{entry(c.assigner, c.text, c.version)}, adp)["chrome"]
		if fmt.Sprint(got) != c.want && !(c.want == "[]" && len(got) == 0) {
			t.Errorf("%s: %+v, want %s", c.name, got, c.want)
		}
	}
	// The sentence only reads that one shape.
	two := affected("Google", "Chrome", [4]string{x, "affected", x, ""}, [4]string{"1.0", "affected", "2.0", ""})
	two.assigner, two.text = "Chrome", "Use after free in V8 in Google Chrome on Android prior to "+x+" allowed"
	if r := read(two); fmt.Sprint(r) != fmt.Sprint([]Range{{From: "1.0", Lt: "2.0"}}) {
		t.Errorf("two statements: %+v", r)
	}
}

// Oracle's VirtualBox records since April 2025 name the last affected release
// of each line; earlier ones say "prior to".
func TestVirtualBoxLastOfLine(t *testing.T) {
	vb, _ := ProductByID("virtualbox")
	rec := func(cve string, vs ...string) ProductCVE {
		a := cveAffected{Vendor: "Oracle Corporation", Product: "Oracle VM VirtualBox"}
		for _, v := range vs {
			a.Versions = append(a.Versions, cveVersion{Version: v, Status: "affected", VersionType: "semver"})
		}
		return ProductCVE{CVE: cve, Product: "virtualbox", Ranges: programRanges(cve, []cveAffected{a}, nil)["virtualbox"]}
	}
	one := rec("CVE-2026-35230", "7.2.6")
	isAffected(t, one, vb, "7.2.0", LaterThan+"7.2.6")
	isAffected(t, one, vb, "7.2.6", LaterThan+"7.2.6")
	notAffected(t, one, vb, "7.2.8", "7.1.14", "7.3.0")
	two := rec("CVE-2025-61760", "7.1.12", "7.2.2")
	isAffected(t, two, vb, "7.1.8", LaterThan+"7.1.12")
	isAffected(t, two, vb, "7.2.0", LaterThan+"7.2.2")
	notAffected(t, two, vb, "7.1.14", "7.2.4", "7.0.24", "6.1.50")
	old := ProductCVE{Ranges: []Range{{Lt: "7.0.24"}, {Lt: "7.1.6"}}}
	isAffected(t, old, vb, "7.1.4", "7.1.6")
	notAffected(t, old, vb, "7.1.6")
	// Other programs: a bare version is that release only.
	git, _ := ProductByID("git")
	notAffected(t, ProductCVE{Ranges: []Range{{Eq: "2.45.0"}}}, git, "2.44.0")
}
