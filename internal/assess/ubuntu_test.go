package assess

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

func deb(name, version, source string) map[string]string {
	return map[string]string{"name": name, "version": version, "source": source, "status": "install ok installed"}
}

// runUbuntu assesses the fixtures with pvebox turned into an Ubuntu 24.04
// host that has these packages and runs this kernel.
func runUbuntu(t *testing.T, version, kernel string, pkgs []map[string]string, change func(*feeds.Data, *snapshot.Snapshot)) *Result {
	t.Helper()
	fd := fixtureFeeds(t)
	fd.USNFiles["noble"] = filepath.Join(testutil.Root(), "testdata", "feeds-src", "usn", "noble.xml")
	major, minor, _ := strings.Cut(version, ".")
	return runWith(t, fd, func(m map[string]*snapshot.Snapshot) {
		s := m["pvebox"]
		setRows(s, "os_version", []map[string]string{{"name": "Ubuntu", "version": version + " LTS", "major": major, "minor": strings.TrimPrefix(minor, "0"), "platform": "ubuntu"}})
		setRows(s, "kernel_info", []map[string]string{{"version": kernel}})
		setRows(s, "deb_packages", pkgs)
		setRows(s, "apt_pending", nil)
		if change != nil {
			change(fd, s)
		}
	})
}

func TestUbuntuNotices(t *testing.T) {
	r := runUbuntu(t, "24.04", "6.8.0-31-generic", []map[string]string{
		deb("exampletls", "3.0.13-0ubuntu3.1", "exampletls-src"),
		deb("libexampletls3t64", "3.0.13-0ubuntu3.1", "exampletls-src"), // the same program
		deb("exampledb-a", "1:15.4-1ubuntu1.2", ""),                     // has the fix
		deb("libexamplejson1", "1.7.17-1", "examplejson"),               // its fix needs Ubuntu Pro
		deb("linux-image-6.8.0-31-generic", "6.8.0-31.31", "linux-signed"),
	}, nil)

	f := find(t, r, "packages/pvebox/fixable")
	if f.Title != "1 package on pvebox has security fixes available" || !strings.Contains(f.Detail, "exampletls-src 3.0.13-0ubuntu3.1 → 3.0.13-0ubuntu3.4 (CVE-2099-7701, CVE-2099-7702)") {
		t.Errorf("fixable: %s\n%s", f.Title, f.Detail)
	}
	if !strings.Contains(strings.Join(f.Evidence, " "), "usn:USN-9001-1") {
		t.Errorf("evidence = %v", f.Evidence)
	}
	// CVE-2099-0001 is on the known-exploited list of the fixtures.
	k := find(t, r, "packages/pvebox/kev/linux")
	if k.Severity != "critical" || !strings.Contains(k.Recommendation, "Upgrade linux to 6.8.0-35 or later") {
		t.Errorf("kernel: %s %s", k.Severity, k.Recommendation)
	}
	p := find(t, r, "packages/pvebox/pro")
	if p.Severity != "low" || p.Title != "1 program on pvebox has security fixes that come only with Ubuntu Pro" || !strings.Contains(p.Detail, "examplejson 1.7.17-1 → 1.7.17-1ubuntu0.1~esm2") || strings.Contains(p.Detail, "gets no free security updates") {
		t.Errorf("pro: %s %s\n%s", p.Severity, p.Title, p.Detail)
	}
	c := checkOf(t, r, "pvebox", "package advisories")
	if c.Status != "fail" || !strings.Contains(c.Note, "5 Ubuntu security notices for 24.04: 2 with fixes available, 1 whose fix comes only with Ubuntu Pro") {
		t.Errorf("check = %s %s", c.Status, c.Note)
	}
	if n := r.Notes["CVE-2099-7701"]; n == nil || len(n.OSV) != 1 || n.OSV[0].Feed != "usn/noble" {
		t.Errorf("knowledge note = %+v", n)
	}
}

// A host with Ubuntu Pro gets those fixes with its updates.
func TestUbuntuWithPro(t *testing.T) {
	pkgs := []map[string]string{deb("libexamplejson1", "1.7.17-1", "examplejson"), deb("other", "1.0-1ubuntu1+esm1", "")}
	r := runUbuntu(t, "24.04", "", pkgs, nil)
	absent(t, r, "packages/pvebox/pro")
	if f := find(t, r, "packages/pvebox/fixable"); !strings.Contains(f.Detail, "examplejson") {
		t.Errorf("detail = %s", f.Detail)
	}
	// apt offers such a version only to a computer that has it.
	r = runUbuntu(t, "24.04", "", pkgs[:1], func(_ *feeds.Data, s *snapshot.Snapshot) {
		setRows(s, "apt_pending", []map[string]string{{"package": "libexamplejson1", "candidate": "1.7.17-1ubuntu0.1~esm2", "origin": "UbuntuESMApps:24.04/noble-apps-security"}})
	})
	absent(t, r, "packages/pvebox/pro")
}

// A compiler and its cross build both make some packages, and a notice then
// names such a package twice, with a version for each.
func TestUbuntuPackageOfTwoSources(t *testing.T) {
	for version, found := range map[string]bool{
		"14.3-1ubuntu1.1":       false, // the compiler's own, fixed
		"14.3-1ubuntu1.1cross1": false, // the cross build's, fixed
		"14.3-1ubuntu1":         true,
		"14.3-1ubuntu1cross1":   true,
	} {
		r := runUbuntu(t, "24.04", "", []map[string]string{deb("examplecc-x86-64", version, "examplecc")}, nil)
		got := false
		for _, f := range r.Findings {
			got = got || f.Key == "packages/pvebox/fixable"
		}
		if got != found {
			t.Errorf("%s: found = %v", version, got)
		}
	}
}

func TestUbuntuKernelStates(t *testing.T) {
	old, fixed := deb("linux-image-6.8.0-31-generic", "6.8.0-31.31", "linux-signed"), deb("linux-image-6.8.0-35-generic", "6.8.0-35.35", "linux-signed")
	unsigned := deb("linux-image-unsigned-6.8.0-31-generic", "6.8.0-31.31", "linux")
	for name, c := range map[string]struct {
		running string
		pkgs    []map[string]string
		found   bool
		note    string
	}{
		"old":                               {"6.8.0-31-generic", []map[string]string{old}, true, ""},
		"the fixed one waits for a restart": {"6.8.0-31-generic", []map[string]string{old, fixed}, false, "wait for a restart"},
		"fixed, the old one kept to fall back on": {"6.8.0-35-generic", []map[string]string{old, fixed}, false, ""},
		"an unsigned one":                         {"6.8.0-31-generic", []map[string]string{unsigned}, true, ""},
		"a container on somebody's kernel":        {"6.8.0-31-generic", []map[string]string{deb("bash", "5", "")}, false, ""},
		"Windows' Linux":                          {"5.15.153.1-microsoft-standard-WSL2", []map[string]string{deb("bash", "5", "")}, false, ""},
	} {
		r := runUbuntu(t, "24.04", c.running, c.pkgs, nil)
		got := false
		for _, f := range r.Findings {
			got = got || f.Key == "packages/pvebox/kev/linux"
		}
		if got != c.found {
			t.Errorf("%s: found = %v", name, got)
		}
		if note := checkOf(t, r, "pvebox", "package advisories").Note; strings.Contains(note, "wait for a restart") != (c.note != "") {
			t.Errorf("%s: %s", name, note)
		}
	}
}

// A notice about a kernel does not say that its fix comes only with Ubuntu Pro.
// One that came out after the free updates of the release ended is such a one,
// and "install the updates" would not help.
func TestUbuntuKernelFixAfterFreeUpdates(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "feeds-src", "usn", "noble.xml"))
	if err != nil {
		t.Fatal(err)
	}
	const day = `<issued date="2026-05-21"/>`
	if strings.Count(string(b), day) != 1 {
		t.Fatal("the test no longer finds the day of the kernel notice")
	}
	run := func(issued string, more ...map[string]string) *Result {
		late := filepath.Join(t.TempDir(), "noble.xml")
		if err := os.WriteFile(late, []byte(strings.Replace(string(b), day, issued, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		pkgs := append([]map[string]string{deb("linux-image-6.8.0-31-generic", "6.8.0-31.31", "linux-signed")}, more...)
		return runUbuntu(t, "24.04", "6.8.0-31-generic", pkgs, func(fd *feeds.Data, _ *snapshot.Snapshot) { fd.USNFiles["noble"] = late })
	}
	// Ubuntu 24.04 gets free updates until May 2029.
	r := run(`<issued date="2029-08-01"/>`)
	absent(t, r, "packages/pvebox/kev/linux")
	if f := find(t, r, "packages/pvebox/pro"); f.Severity != "high" || !strings.Contains(f.Detail, "linux 6.8.0-31 → 6.8.0-35 (CVE-2099-0001), used in real attacks: CVE-2099-0001") {
		t.Errorf("pro: %s\n%s", f.Severity, f.Detail)
	}
	// With Pro, and before that day, and when the file gives no day, the updates bring it.
	for name, r := range map[string]*Result{
		"with Pro":     run(`<issued date="2029-08-01"/>`, deb("other", "1.0-1ubuntu1+esm1", "")),
		"the last day": run(`<issued date="2029-05-31"/>`),
		"no day":       run(""),
	} {
		absent(t, r, "packages/pvebox/pro")
		if f := find(t, r, "packages/pvebox/kev/linux"); !strings.Contains(f.Recommendation, "Upgrade linux to 6.8.0-35 or later") {
			t.Errorf("%s: %s", name, f.Recommendation)
		}
	}
}

// Without the notices the check says so, and asks nobody to run a command
// that whitehat runs by itself.
func TestUbuntuWithoutNotices(t *testing.T) {
	pkgs := []map[string]string{deb("exampletls", "3.0.13-0ubuntu3.1", "")}
	for version, want := range map[string]string{"24.04": "once a day", "31.04": "does not know Ubuntu 31.04 yet"} {
		r := runUbuntu(t, version, "", pkgs, func(fd *feeds.Data, _ *snapshot.Snapshot) { delete(fd.USNFiles, "noble") })
		if c := checkOf(t, r, "pvebox", "package advisories"); c.Status != "skip" {
			t.Errorf("%s: check = %+v", version, c)
		}
		if got := strings.Join(r.Coverage, "\n"); !strings.Contains(got, want) {
			t.Errorf("%s: coverage does not say %q:\n%s", version, want, got)
		}
	}
}

// The report lists only the notices of the releases it used.
func TestOnlyUsedNoticesAreListed(t *testing.T) {
	meta := func(fd *feeds.Data) {
		for _, n := range []string{"usn/noble", "usn/trusty"} {
			fd.Metas[n] = feeds.Meta{Source: n, FetchedAt: testutil.FetchedAt.Add(-300 * 24 * time.Hour)}
		}
	}
	list := func(r *Result) (out string) {
		for _, f := range r.Feeds {
			if strings.HasPrefix(f.Source, "usn/") {
				out += f.Source + " "
			}
		}
		return out
	}
	if got := list(runUbuntu(t, "24.04", "", []map[string]string{deb("a", "1", "")}, func(fd *feeds.Data, _ *snapshot.Snapshot) { meta(fd) })); got != "usn/noble " {
		t.Errorf("with an Ubuntu host: %q", got)
	}
	fd := fixtureFeeds(t)
	meta(fd)
	if r := runWith(t, fd, nil); list(r) != "" || strings.Contains(strings.Join(r.Coverage, "\n"), "usn/") {
		t.Errorf("without one: %q", list(r))
	}
}

// Asked today and told that nothing changed, a source is as good as one that
// was downloaded today.
func TestAskedTodayIsNotStale(t *testing.T) {
	const day = 24 * time.Hour
	for _, c := range []struct {
		fetched, checked time.Duration // how long ago
		stale            bool
	}{{300 * day, time.Hour, false}, {300 * day, 300 * day, true}, {time.Hour, 0, false}} {
		r := runUbuntu(t, "24.04", "", []map[string]string{deb("a", "1", "")}, func(fd *feeds.Data, _ *snapshot.Snapshot) {
			fd.Metas["usn/noble"] = feeds.Meta{Source: "usn/noble", FetchedAt: Now.Add(-c.fetched), CheckedAt: Now.Add(-c.checked)}
		})
		for _, f := range r.Feeds {
			if f.Source == "usn/noble" && f.Stale != c.stale {
				t.Errorf("fetched %v ago, asked %v ago: stale = %v (%s)", c.fetched, c.checked, f.Stale, f.Note)
			}
		}
	}
}

func TestUbuntuFreeUntil(t *testing.T) {
	for v, want := range map[string]string{"24.04": "2029-05-31", "20.04": "2025-05-31", "25.10": "2026-07-31", "26.04": "2031-05-31", "x": "0001-01-01"} {
		if got := ubuntuFreeUntil(v).Format("2006-01-02"); got != want {
			t.Errorf("%s: %s, want %s", v, got, want)
		}
	}
}
