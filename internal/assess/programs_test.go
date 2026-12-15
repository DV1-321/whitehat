package assess

import (
	"strings"
	"testing"

	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
)

func productRecords(t *testing.T, lines ...string) *feeds.Products {
	t.Helper()
	p, err := feeds.ParseProductIndex(strings.NewReader("{\"catalog\":5}\n" + strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func programCheck(t *testing.T, r *Result) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.Host == "winbox" && c.Name == "installed programs" {
			return c
		}
	}
	t.Fatal("no check of installed programs on winbox")
	return Check{}
}

// The fixture's winbox has Tailscale 1.90.0. A record that names that version
// makes a finding; Tailscale keeps
// only its newest release up, so the advice is the highest fixed version.
func TestInstalledProgramWithRecord(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = productRecords(t,
		`{"cve":"CVE-2026-40001","product":"tailscale","title":"Local users can read the node key","severity":"high","ranges":[{"lt":"1.90.4"}]}`,
		`{"cve":"CVE-2026-40002","product":"tailscale","title":"Only the next line is named as fixed","ranges":[{"lt":"1.92.1"}]}`,
		`{"cve":"CVE-2025-30001","product":"tailscale","title":"Fixed long ago","ranges":[{"lt":"1.80.0"}]}`,
		`{"cve":"CVE-2026-40003","product":"git","title":"Another program","severity":"critical","ranges":[{"lt":"99.0"}]}`)
	r := runWith(t, fd, nil)

	f := find(t, r, "programs/winbox/versions")
	if f.Category != "package-vulns" || len(f.KEV) != 0 {
		t.Errorf("category %q, KEV %v", f.Category, f.KEV)
	}
	if got := strings.Join(f.CVEs, " "); got != "CVE-2026-40002 CVE-2026-40001" {
		t.Errorf("CVEs named: %s", got)
	}
	for _, want := range []string{"Tailscale 1.90.0: 2 records name this version", "update to 1.92.1 or later)", "does not say the weakness can be reached"} {
		if !strings.Contains(f.Detail, want) {
			t.Errorf("detail lacks %q:\n%s", want, f.Detail)
		}
	}
	// whitehat's own updater is offered, so the page shows "Fix this" and no
	// model is asked; the fix is partial, so only a new collection clears it.
	if len(f.Fixes) != 1 || f.Fixes[0] != (Fix{"control", "program-updates"}) || !f.FixesPartial || !strings.Contains(f.Recommendation, "whitehat fix -key programs/winbox/versions") {
		t.Errorf("fixes %+v partial %v: %s", f.Fixes, f.FixesPartial, f.Recommendation)
	}
	if f.Facts["program_tailscale_1.90.0"] != "1.92.1" {
		t.Errorf("facts: %v", f.Facts)
	}
	if c := programCheck(t, r); c.Status != "fail" || !strings.Contains(c.Note, "Tailscale 1.90.0") {
		t.Errorf("check: %+v", c)
	}
}

// Updated, the same records no longer name the version: the finding is gone
// with the next collection.
func TestInstalledProgramUpdated(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = productRecords(t,
		`{"cve":"CVE-2026-40001","product":"tailscale","severity":"high","ranges":[{"lt":"1.90.4"}]}`)
	r := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Tailscale", "version": "1.90.4"}, {"name": "Some Other Program", "version": "1.0"}})
	})
	absent(t, r, "programs/winbox/versions")
	if c := programCheck(t, r); c.Status != "pass" || !strings.Contains(c.Note, "1 program compared") {
		t.Errorf("check: %+v", c)
	}
}

// Without the records the check is skipped and the report says so, never
// "nothing found".
func TestInstalledProgramsWithoutRecords(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = nil
	r := runWith(t, fd, nil)
	absent(t, r, "programs/winbox/versions")
	if c := programCheck(t, r); c.Status != "skip" {
		t.Errorf("check: %+v", c)
	}
	cov := strings.Join(r.Coverage, "\n")
	for _, want := range []string{"not compared with the public CVE records, because they are not downloaded", "neither is Microsoft Office"} {
		if !strings.Contains(cov, want) {
			t.Errorf("coverage lacks %q", want)
		}
	}
}

// A Java of the line a record names, at or before the release it names, is
// counted; the advice is a later release.
func TestInstalledJava(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = productRecords(t,
		`{"cve":"CVE-2026-40010","product":"java","severity":"critical","ranges":[{"eq":"8.0.511"},{"eq":"17.0.21"},{"eq":"21.0.9"}]}`,
		`{"cve":"CVE-2026-40011","product":"java","ranges":[{"eq":"17.0.9"}]}`)
	r := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Microsoft Build of OpenJDK 17.0.21+9 (x64)", "version": "17.0.21.9"}})
	})
	f := find(t, r, "programs/winbox/versions")
	if !strings.Contains(f.Detail, "Java 17.0.21: 1 record names this version") || !strings.Contains(f.Detail, "update to a release later than 17.0.21") || !strings.Contains(f.Detail, "Oracle's") {
		t.Errorf("detail:\n%s", f.Detail)
	}
	if got := f.Facts["program_java_17.0.21"]; got != "a release later than 17.0.21" {
		t.Errorf("fact: %q", got)
	}
}

// The advice goes by how each maker keeps older releases alive: Node.js by
// the first number, Python by the first two.
func TestInstalledProgramAdviceByLine(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = productRecords(t,
		`{"cve":"CVE-2026-40020","product":"node.js","ranges":[{"lt":"22.14.1"},{"lt":"24.22.3"}]}`,
		`{"cve":"CVE-2026-40021","product":"python","ranges":[{"from":"3.12.0","lt":"3.12.16"}]}`,
		`{"cve":"CVE-2026-40022","product":"python","ranges":[{"lt":"3.16.0"}]}`)
	r := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Node.js", "version": "24.19.0"}, {"name": "Python 3.13.2 (64-bit)", "version": "3.13.2150.0"}})
	})
	f := find(t, r, "programs/winbox/versions")
	for _, want := range []string{"Node.js 24.19.0: 1 record names this version, the newest CVE-2026-40020 (update to 24.22.3 or later)",
		"Python 3.13.2: 1 record names this version, the newest CVE-2026-40022 (the records name only a newer line of releases as fixed, up to 3.16.0)"} {
		if !strings.Contains(f.Detail, want) {
			t.Errorf("detail lacks %q:\n%s", want, f.Detail)
		}
	}
	if strings.Contains(f.Recommendation, "No update can clear") {
		t.Errorf("a line that still has installers was called stuck: %s", f.Recommendation)
	}
}

// A Python whose records name only the first release of the next line as
// fixed has nothing to install yet: it waits on its maker, is not among what
// to update, and alone carries no fix. A Chrome in the same finding brings
// Google's own updater (maker-updates) along with winget. A line further
// back, with newer lines out, is still told to update.
func TestInstalledProgramWaitsOnItsMaker(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = productRecords(t,
		`{"cve":"CVE-2026-147483","product":"python","ranges":[{"lt":"3.16.0"}]}`,
		`{"cve":"CVE-2026-148125","product":"chrome","ranges":[{"lt":"159.0.8154.58"}]}`)
	with := func(rows ...map[string]string) Finding {
		r := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) { setRows(snaps["winbox"], "programs", rows) })
		return find(t, r, "programs/winbox/versions")
	}
	py := map[string]string{"name": "Python 3.15.3 (64-bit)", "version": "3.15.3150.0"}
	f := with(py)
	if len(f.Fixes) != 0 || f.FixesPartial || strings.Contains(f.Recommendation, "Update Python") ||
		!strings.Contains(f.Recommendation, "There is nothing to install for Python 3.15.3 yet") || !strings.Contains(f.Recommendation, "or Python 3.16 once it is out") {
		t.Errorf("alone: fixes %+v partial %v\n%s", f.Fixes, f.FixesPartial, f.Recommendation)
	}
	if !strings.Contains(f.Detail, "no release of the 3.15 line is fixed yet; the records name only 3.16.0, the first release of the next line, as fixed") {
		t.Errorf("detail:\n%s", f.Detail)
	}
	if got := f.Facts["program_python_3.15.3"]; got != "no fixed release of its line yet" {
		t.Errorf("fact: %q", got)
	}

	f = with(py, map[string]string{"name": "Google Chrome", "version": "158.0.8127.108"})
	if len(f.Fixes) != 2 || f.Fixes[0] != (Fix{"control", "program-updates"}) || f.Fixes[1] != (Fix{"control", "maker-updates"}) || !f.FixesPartial {
		t.Errorf("with Chrome: fixes %+v partial %v", f.Fixes, f.FixesPartial)
	}
	if !strings.HasPrefix(f.Recommendation, "Update Google Chrome. ") || !strings.Contains(f.Recommendation, "has Google's own updater update Google Chrome") ||
		!strings.Contains(f.Recommendation, "There is nothing to install for Python 3.15.3 yet") || !strings.HasPrefix(f.Title, "2 programs on winbox are") {
		t.Errorf("with Chrome: %s\n%s", f.Title, f.Recommendation)
	}

	f = with(map[string]string{"name": "Python 3.14.2 (64-bit)", "version": "3.14.2150.0"})
	if !strings.HasPrefix(f.Recommendation, "Update Python. ") || len(f.Fixes) != 1 || strings.Contains(f.Recommendation, "nothing to install") {
		t.Errorf("3.14 with 3.15 out: fixes %+v\n%s", f.Fixes, f.Recommendation)
	}
}

// A fix that exists only as source code is no advice to update: python.org
// published no Windows installer of 3.12 after 3.12.10, so the advice is a
// newer line. That Python is a finding of its own, whose fix installs the
// newest Python and removes 3.12; the other programs stay in the finding that
// winget updates.
func TestInstalledProgramWithoutInstaller(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = productRecords(t,
		`{"cve":"CVE-2026-40021","product":"python","ranges":[{"from":"3.12.0","lt":"3.12.16"}]}`,
		`{"cve":"CVE-2026-40022","product":"python","ranges":[{"lt":"3.16.0"}]}`,
		`{"cve":"CVE-2026-40001","product":"tailscale","severity":"high","ranges":[{"lt":"1.90.4"}]}`)
	r := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Python 3.12.10 (64-bit)", "version": "3.12.10150.0"}, {"name": "Tailscale", "version": "1.90.0"}})
	})
	f := find(t, r, "programs/winbox/python-3.12")
	want := "Python 3.12.10: 2 records name this version, the newest CVE-2026-40022 (fixed in 3.12.16 or later, but its maker published no public Windows installer of the 3.12 line after 3.12.10: move to a newer line of releases; 1 record names only a newer line of releases as fixed, up to 3.16.0)"
	if !strings.Contains(f.Detail, want) {
		t.Errorf("detail lacks %q:\n%s", want, f.Detail)
	}
	if f.Title != "Python 3.12 on winbox needs to be replaced by a newer Python" || len(f.Fixes) != 1 || f.Fixes[0] != (Fix{"python-line", "3.12"}) || f.FixesPartial {
		t.Errorf("title %q, fixes %+v partial %v", f.Title, f.Fixes, f.FixesPartial)
	}
	if !strings.Contains(f.Recommendation, "Press Fix this on whitehat's page on winbox") || !strings.Contains(f.Recommendation, "then removes Python 3.12") {
		t.Errorf("recommendation: %s", f.Recommendation)
	}
	if got := f.Facts["program_python_3.12.10"]; got != "a newer line of releases" {
		t.Errorf("fact: %q", got)
	}
	if strings.Join(f.CVEs, " ") != "CVE-2026-40022 CVE-2026-40021" || f.Category != "package-vulns" {
		t.Errorf("CVEs %v, category %q", f.CVEs, f.Category)
	}
	rest := find(t, r, "programs/winbox/versions")
	if strings.Contains(rest.Detail, "Python") || strings.Contains(rest.Recommendation, "Python") || !strings.Contains(rest.Detail, "Tailscale 1.90.0") || strings.Join(rest.CVEs, " ") != "CVE-2026-40001" {
		t.Errorf("the winget finding speaks of Python too:\n%s\n%s\n%v", rest.Detail, rest.Recommendation, rest.CVEs)
	}
	if c := programCheck(t, r); c.Status != "fail" || !strings.Contains(c.Note, "Python") || !strings.Contains(c.Note, "Tailscale") {
		t.Errorf("check: %+v", c)
	}

	// Python alone: no finding for winget at all.
	r = runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Python 3.12.10 (64-bit)", "version": "3.12.10150.0"}, {"name": "Python 3.12.10 (32-bit)", "version": "3.12.10150.0"}})
	})
	find(t, r, "programs/winbox/python-3.12")
	absent(t, r, "programs/winbox/versions")
}

// Node.js records name the last affected release of each line, or a whole line
// that gets no more fixes.
func TestInstalledNodeLines(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = productRecords(t,
		`{"cve":"CVE-2026-40030","product":"node.js","severity":"high","ranges":[{"from":"22","le":"22.23.3"},{"from":"24","le":"24.22.0"}]}`,
		`{"cve":"CVE-2026-40031","product":"node.js","ranges":[{"all":"18"},{"from":"20.0","le":"20.19.1"}]}`)
	r := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Node.js", "version": "24.19.0"}})
	})
	f := find(t, r, "programs/winbox/versions")
	if want := "Node.js 24.19.0: 1 record names this version, the newest CVE-2026-40030 (update to a release later than 24.22.0)"; !strings.Contains(f.Detail, want) {
		t.Errorf("detail lacks %q:\n%s", want, f.Detail)
	}
	if got := f.Facts["program_node.js_24.19.0"]; got != "a release later than 24.22.0" {
		t.Errorf("fact: %q", got)
	}
	// A later release of the same line fixes it, so nodejs.org's own installer
	// is offered next to winget, for that line.
	if len(f.Fixes) != 2 || f.Fixes[0] != (Fix{"control", "program-updates"}) || f.Fixes[1] != (Fix{"node-line", "24"}) || !f.FixesPartial ||
		!strings.Contains(f.Recommendation, "it downloads the installer of the newest Node.js 24, checks it against nodejs.org's checksum") {
		t.Errorf("fixes %+v partial %v\n%s", f.Fixes, f.FixesPartial, f.Recommendation)
	}
	r = runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Node.js", "version": "18.20.8"}})
	})
	f = find(t, r, "programs/winbox/versions")
	if want := "Node.js 18.20.8: 1 record names this version, the newest CVE-2026-40031 (1 record names no release of the 18.x line as fixed: move to a newer line of releases)"; !strings.Contains(f.Detail, want) {
		t.Errorf("detail lacks %q:\n%s", want, f.Detail)
	}
	if got := f.Facts["program_node.js_18.20.8"]; got != "a newer line of releases" {
		t.Errorf("fact: %q", got)
	}
	// No release of its line is fixed: an update within the line would not help.
	for _, fx := range f.Fixes {
		if fx.Kind == "node-line" {
			t.Errorf("a line with no fixed release is offered nodejs.org's installer: %+v", f.Fixes)
		}
	}
}

// A record in CISA's list of exploited weaknesses raises the finding.
func TestInstalledProgramInKEV(t *testing.T) {
	fd := fixtureFeeds(t)
	k, err := feeds.ParseKEV(strings.NewReader(`{"vulnerabilities":[{"cveID":"CVE-2025-8088","vendorProject":"RARLAB","product":"WinRAR","vulnerabilityName":"RARLAB WinRAR Path Traversal Vulnerability","dateAdded":"2025-08-12"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	fd.KEV = k
	fd.Products = productRecords(t,
		`{"cve":"CVE-2025-8088","product":"winrar","title":"Path traversal vulnerability in WinRAR","severity":"high","ranges":[{"le":"7.12"}]}`,
		`{"cve":"CVE-2026-14191","product":"winrar","severity":"high","ranges":[{"lt":"7.23"}]}`)
	r := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "WinRAR 7.01 (64-bit)", "version": "7.01.0"}})
	})
	f := find(t, r, "programs/winbox/versions")
	if f.Severity != "high" || strings.Join(f.KEV, " ") != "CVE-2025-8088" {
		t.Errorf("severity %q, KEV %v", f.Severity, f.KEV)
	}
	for _, want := range []string{"WinRAR 7.01.0: 2 records name this version", "update to 7.23 or later", "CVE-2025-8088"} {
		if !strings.Contains(f.Detail, want) {
			t.Errorf("detail lacks %q:\n%s", want, f.Detail)
		}
	}
	r = runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "WinRAR 7.13 (64-bit)", "version": "7.13.0"}})
	})
	if f := find(t, r, "programs/winbox/versions"); len(f.KEV) != 0 {
		t.Errorf("7.13 is after the last affected release, KEV %v", f.KEV)
	}
}

// A Java patch build after the last affected one is not named; the one
// before it is, and the advice names the release after the last affected.
func TestJavaPatchBuild(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = productRecords(t, `{"cve":"CVE-2026-114938","product":"java","severity":"medium","ranges":[{"eq":"17.0.21.0.3"}]}`)
	row := func(name, version string) func(map[string]*snapshot.Snapshot) {
		return func(snaps map[string]*snapshot.Snapshot) {
			setRows(snaps["winbox"], "programs", []map[string]string{{"name": name, "version": version}})
		}
	}
	r := runWith(t, fd, row("Microsoft Build of OpenJDK  17.0.21.1+2 (x64)", "17.0.21.102"))
	absent(t, r, "programs/winbox/versions")
	r = runWith(t, fd, row("Microsoft Build of OpenJDK  17.0.21.0.2+1 (x64)", "17.0.21.21"))
	if f := find(t, r, "programs/winbox/versions"); !strings.Contains(f.Detail, "update to a release later than 17.0.21.0.3") {
		t.Errorf("detail:\n%s", f.Detail)
	}
}

// Mozilla keeps only the newest Firefox release up (ESR is its own program),
// so the advice is the highest fixed version, never a dot release of an old
// major: Firefox 97 got 97.0.2 in March 2022, then nothing more.
func TestInstalledFirefoxAdvice(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = productRecords(t,
		`{"cve":"CVE-2022-26485","product":"firefox","severity":"high","ranges":[{"lt":"97.0.2"}]}`,
		`{"cve":"CVE-2022-0843","product":"firefox","severity":"high","ranges":[{"lt":"98"}]}`,
		`{"cve":"CVE-2025-9180","product":"firefox","severity":"high","ranges":[{"lt":"142"}]}`)
	for _, v := range []string{"97.0.1", "131.0.1"} {
		r := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
			setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Mozilla Firefox (x64 en-US)", "version": v}})
		})
		f := find(t, r, "programs/winbox/versions")
		if !strings.Contains(f.Detail, "Mozilla Firefox "+v+": ") || !strings.Contains(f.Detail, "(update to 142 or later)") || strings.Contains(f.Detail, "newer line") {
			t.Errorf("%s detail:\n%s", v, f.Detail)
		}
		if f.Facts["program_firefox_"+v] != "142" {
			t.Errorf("%s facts: %v", v, f.Facts)
		}
	}
}

// A record that names only the last affected release of a newer line names
// that release as affected, not fixed: the advice for another line says "a
// release later than" it (CVE-2023-0667 names 3.6.13 and 4.0.5 as the last
// affected). A record that names the same release as fixed does not undo
// that, and a higher fixed release replaces it.
func TestInstalledProgramOtherLineLastAffected(t *testing.T) {
	wireshark := func(lines ...string) Finding {
		fd := fixtureFeeds(t)
		fd.Products = productRecords(t, lines...)
		r := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
			setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Wireshark 3.4.16 64-bit", "version": "3.4.16"}})
		})
		return find(t, r, "programs/winbox/versions")
	}
	last := `{"cve":"CVE-2023-0667","product":"wireshark","ranges":[{"le":"4.0.5"},{"le":"3.6.13"}]}`
	for _, c := range []struct {
		lines []string
		want  string
	}{
		{[]string{last}, "(the records name only a newer line of releases as fixed, up to a release later than 3.6.13)"},
		{[]string{last, `{"cve":"CVE-2026-40040","product":"wireshark","ranges":[{"lt":"3.6.13"}]}`}, "(the records name only a newer line of releases as fixed, up to a release later than 3.6.13)"},
		{[]string{last, `{"cve":"CVE-2026-40041","product":"wireshark","ranges":[{"lt":"4.2.0"}]}`}, "(the records name only a newer line of releases as fixed, up to 4.2.0)"},
	} {
		if f := wireshark(c.lines...); !strings.Contains(f.Detail, c.want) || strings.Contains(f.Detail, "fixed, up to 3.6.13") {
			t.Errorf("detail lacks %q:\n%s", c.want, f.Detail)
		}
	}
}

// A record that names the last release with a Windows installer as the last
// affected one leaves no update of that line to install either.
func TestInstalledProgramLastAffectedWithoutInstaller(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = productRecords(t,
		`{"cve":"CVE-2026-40023","product":"python","ranges":[{"from":"3.12.0","le":"3.12.10"}]}`)
	r := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Python 3.12.9 (64-bit)", "version": "3.12.9150.0"}})
	})
	f := find(t, r, "programs/winbox/python-3.12")
	if want := "Python 3.12.9: 1 record names this version, the newest CVE-2026-40023 (fixed in a release later than 3.12.10, but its maker published no public Windows installer of the 3.12 line after 3.12.10: move to a newer line of releases)"; !strings.Contains(f.Detail, want) {
		t.Errorf("detail lacks %q:\n%s", want, f.Detail)
	}
	absent(t, r, "programs/winbox/versions")
	// Last affected before the last installer: an update of the line still clears it.
	fd.Products = productRecords(t,
		`{"cve":"CVE-2026-40024","product":"python","ranges":[{"from":"3.12.0","le":"3.12.9"}]}`)
	r = runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Python 3.12.9 (64-bit)", "version": "3.12.9150.0"}})
	})
	f = find(t, r, "programs/winbox/versions")
	if !strings.Contains(f.Detail, "(update to a release later than 3.12.9)") || strings.Contains(f.Recommendation, "No update can clear") {
		t.Errorf("le 3.12.9 was called stuck:\n%s\n%s", f.Detail, f.Recommendation)
	}
}

// CISA lists old Java records as used in attacks; an old Java 7 they name is
// marked, and the finding is raised.
func TestInstalledJavaKEV(t *testing.T) {
	fd := fixtureFeeds(t)
	k, err := feeds.ParseKEV(strings.NewReader(`{"vulnerabilities":[{"cveID":"CVE-2015-2590","vendorProject":"Oracle","product":"Java SE","vulnerabilityName":"Oracle Java SE Unspecified Vulnerability","dateAdded":"2022-05-25"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	fd.KEV = k
	fd.Products = productRecords(t, `{"cve":"CVE-2015-2590","product":"java","severity":"critical","ranges":[{"eq":"6.0.95"},{"eq":"7.0.80"},{"eq":"8.0.45"}]}`)
	r := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Java 7 Update 80", "version": "7.0.800"}})
	})
	f := find(t, r, "programs/winbox/versions")
	if f.Severity != "high" || strings.Join(f.KEV, " ") != "CVE-2015-2590" || !strings.Contains(f.Detail, "CISA lists CVE-2015-2590") {
		t.Errorf("severity %q, KEV %v:\n%s", f.Severity, f.KEV, f.Detail)
	}
	r = runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{{"name": "Java 8 Update 431 (64-bit)", "version": "8.0.4310.11"}})
	})
	for _, f := range r.Findings {
		if f.Key == "programs/winbox/versions" {
			t.Errorf("Java 8u431 was named:\n%s", f.Detail)
		}
	}
}

// Oracle's records name only the Java lines it still updates; an install of a
// line it ended is a finding with no record, and the advice is a newer line.
// Java 7 Update 80 is the last public release of 7: a fix "later than 7.0.511"
// is for paying customers only.
func TestInstalledJavaEndedLine(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = productRecords(t,
		`{"cve":"CVE-2025-53057","product":"java","severity":"high","ranges":[{"eq":"8.0.461"},{"eq":"11.0.28"},{"eq":"17.0.16"},{"eq":"21.0.8"},{"eq":"25.0.0"}]}`,
		`{"cve":"CVE-2025-50059","product":"java","severity":"high","ranges":[{"eq":"21.0.7"},{"eq":"24.0.1"}]}`,
		`{"cve":"CVE-2026-71054","product":"java","severity":"medium","ranges":[{"eq":"7.0.511"}]}`)
	run := func(rows ...[2]string) *Result {
		var rs []map[string]string
		for _, r := range rows {
			rs = append(rs, map[string]string{"name": r[0], "version": r[1]})
		}
		return runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) { setRows(snaps["winbox"], "programs", rs) })
	}
	r := run([2]string{"Java(TM) SE Development Kit 24.0.2 (64-bit)", "24.0.2.0"}, [2]string{"Java 7 Update 80", "7.0.800"},
		[2]string{"Eclipse Temurin JDK with Hotspot 21.0.5+11 (x64)", "21.0.5.11"})
	f := find(t, r, "programs/winbox/versions")
	for _, want := range []string{
		"Java 24.0.2: no record names this version (Oracle published no update of the 24 line after 24.0.2, and Oracle's records name only the lines still updated: move to a newer line of releases)",
		"Java 21.0.5: 2 records name this version", "(update to a release later than 21.0.8)",
		"Java 7.0.80: 1 record names this version, the newest CVE-2026-71054 (fixed in a release later than 7.0.511, but Oracle published no public Windows installer of the 7.0 line after 7.0.80",
	} {
		if !strings.Contains(f.Detail, want) {
			t.Errorf("detail lacks %q:\n%s", want, f.Detail)
		}
	}
	if strings.Contains(f.Detail, "update to a release later than 7.0.511") {
		t.Errorf("Java 7 was told to update to a release for paying customers:\n%s", f.Detail)
	}
	for _, want := range []string{"Java 24.0.2 is of a line of releases Oracle no longer updates, the last release of which was 24.0.2: install a newer line of Java, then remove Java 24 once nothing needs it.", "No update can clear Java 7.0.80"} {
		if !strings.Contains(f.Recommendation, want) {
			t.Errorf("recommendation lacks %q:\n%s", want, f.Recommendation)
		}
	}
	if !strings.Contains(strings.Join(f.Evidence, " "), "rule:java-24-ended") {
		t.Errorf("no evidence for the ended line: %v", f.Evidence)
	}
	if f.Facts["program_java_24.0.2"] != "a newer line of releases" {
		t.Errorf("facts: %v", f.Facts)
	}
	checks := 0
	for _, c := range r.Checks {
		if c.Host == "winbox" && strings.Contains(c.Note, "compared with the public CVE records") {
			checks++
			if c.Status != "fail" || !strings.Contains(c.Note, "or of a line of releases its maker no longer updates") {
				t.Errorf("check: %+v", c)
			}
		}
	}
	if checks == 0 {
		t.Error("no check of the installed programs")
	}

	// A release of the line that records name: still a newer line, not "a
	// release later than 24.0.1".
	f = find(t, run([2]string{"Java(TM) SE Development Kit 24.0.1 (64-bit)", "24.0.1.0"}), "programs/winbox/versions")
	if !strings.Contains(f.Detail, "Java 24.0.1: 1 record names this version, the newest CVE-2025-50059 (Oracle published no update of the 24 line after 24.0.2: move to a newer line of releases)") || strings.Contains(f.Detail, "later than 24.0.1") {
		t.Errorf("24.0.1:\n%s", f.Detail)
	}
	// Oracle's own patch release of an ended line is read whole and is that
	// line's last release.
	f = find(t, run([2]string{"Java(TM) SE Development Kit 26.0.2.1 (64-bit)", "26.0.2.1"}), "programs/winbox/versions")
	if !strings.Contains(f.Detail, "Java 26.0.2.1: no record names this version (Oracle published no update of the 26 line after 26.0.2.1") {
		t.Errorf("26.0.2.1:\n%s", f.Detail)
	}
	// A finding of an ended line alone says so, and offers no update.
	if f.Title != "1 program on winbox is of a line of releases no longer updated" || len(f.Fixes) != 0 || f.FixesPartial ||
		strings.Contains(f.Detail, "This says the version installed is one a record names") || strings.Contains(f.Recommendation, "winget") {
		t.Errorf("ended line alone: %q fixes %v\n%s\n%s", f.Title, f.Fixes, f.Detail, f.Recommendation)
	}
	// Another maker's build of Java 7 past Oracle's last public release is not
	// told that Oracle published no installer after 7u80.
	f = find(t, run([2]string{"Azul Zulu JDK 7.56.0.11 (7u352), 64-bit", "7.56.0.11"}), "programs/winbox/versions")
	if strings.Contains(f.Detail+f.Recommendation, "public Windows installer") || !strings.Contains(f.Detail, "Java 7.0.352: 1 record names this version") {
		t.Errorf("Zulu 7u352:\n%s\n%s", f.Detail, f.Recommendation)
	}
	// A supported line, and another maker's build later than Oracle's last
	// release of an ended line: the records alone decide.
	for _, row := range [][2]string{{"Eclipse Temurin JDK with Hotspot 21.0.5+11 (x64)", "21.0.5.11"}, {"Azul Zulu JDK 15.46.17 (15.0.10), 64-bit", "15.46.17"}} {
		for _, f := range run(row).Findings {
			if f.Key == "programs/winbox/versions" && strings.Contains(f.Detail+f.Recommendation, "no update of the") {
				t.Errorf("%s was called an ended line:\n%s", row[0], f.Detail)
			}
		}
	}
}

// A build of OpenJDK that patches a release out of turn carries none of the
// next quarter's fixes, so it is named by the records that name that release.
// A record naming only a newer line gives the model "a newer line".
func TestInstalledOpenJDKPatchBuild(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.Products = productRecords(t,
		`{"cve":"CVE-2023-22081","product":"java","severity":"medium","ranges":[{"eq":"8.0.381"},{"eq":"11.0.20"},{"eq":"17.0.8"}]}`,
		`{"cve":"CVE-2026-116566","product":"python","severity":"high","ranges":[{"lt":"3.16.0"}]}`)
	r := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "programs", []map[string]string{
			{"name": "Eclipse Temurin JDK with Hotspot 17.0.8.1+1 (x64)", "version": "17.0.8.101"},
			{"name": "Python 3.13.5 (64-bit)", "version": "3.13.5150.0"},
		})
	})
	f := find(t, r, "programs/winbox/versions")
	if !strings.Contains(f.Detail, "Java 17.0.8.1: 1 record names this version, the newest CVE-2023-22081 (update to a release later than 17.0.8); 17.0.8.1 only undoes a regression of 17.0.8, out of turn, and carries none of the fixes after it, so it counts as 17.0.8") {
		t.Errorf("Temurin 17.0.8.1:\n%s", f.Detail)
	}
	if got := f.Facts["program_python_3.13.5"]; got != "a newer line of releases" {
		t.Errorf("fact for a newer line only: %q", got)
	}
}
