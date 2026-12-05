package assess

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// These tests pin down mistakes found in review. Each one changes a single
// thing in the synthetic lab and checks the answer that used to be wrong.

func fixtureFeeds(t *testing.T) *feeds.Data {
	t.Helper()
	return feeds.NewStore(testutil.BuildStore(t)).Load(feeds.LoadOptions{})
}

func runWith(t *testing.T, fd *feeds.Data, change func(map[string]*snapshot.Snapshot)) *Result {
	t.Helper()
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	snaps, problems, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(snaps)
	}
	return Run(Input{Charter: c, Snapshots: snaps, SnapshotProblems: problems, Feeds: fd, Now: Now})
}

func checkOf(t *testing.T, r *Result, host, name string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.Host == host && c.Name == name {
			return c
		}
	}
	t.Fatalf("no check %q for %s", name, host)
	return Check{}
}

func setRows(s *snapshot.Snapshot, table string, rows []map[string]string) {
	t := s.Tables[table]
	t.Rows = rows
	t.Error = ""
	if t.Source == "" {
		t.Source = "osquery"
	}
	// The collector of today says in its question that it reads UsePAM; the
	// assessment takes an sshd_config table without that as an older one.
	if table == "sshd_config" && t.Query == "" {
		t.Source, t.Query = "config-files", "the values of PasswordAuthentication, KbdInteractiveAuthentication, UsePAM, AuthenticationMethods"
	}
	s.Tables[table] = t
}

// Early in a month Microsoft's newest document may not list Windows yet. That
// must not read as "this Windows version is out of support", and it must not
// hide the update that really is missing.
func TestNewestReleaseWithoutWindows(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.MSRC = append([]*feeds.MSRCDoc{{
		ID: "2026-Dec", Title: "December 2026 Security Updates",
		Products: map[string]string{"1": "Microsoft Edge (Chromium-based)"},
		Vulns:    []feeds.MSRCVuln{{CVE: "CVE-2099-9999"}},
	}}, fd.MSRC...)
	r := runWith(t, fd, nil)
	absent(t, r, "windows/winbox/unlisted")
	f := find(t, r, "windows/winbox/updates")
	if f.Severity != "critical" || f.Facts["kb"] != "KB5099002" {
		t.Errorf("missing-update finding changed: %s %v", f.Severity, f.Facts)
	}
	if !strings.Contains(strings.Join(r.Coverage, "\n"), "2026-Dec release does not list Windows yet") {
		t.Errorf("coverage should say which release was used: %q", r.Coverage)
	}
	// oldwin's version really is absent from the newest Windows release.
	find(t, r, "windows/oldwin/unlisted")
}

// "Nothing pending" from package lists that have not been refreshed for
// months is not a pass.
func TestStalePackageLists(t *testing.T) {
	old := Now.AddDate(0, 0, -200).Unix()
	r := runWith(t, fixtureFeeds(t), func(m map[string]*snapshot.Snapshot) {
		s := m["pvebox"]
		setRows(s, "apt_pending", nil)
		setRows(s, "apt_metadata", []map[string]string{
			{"path": "/var/lib/apt/lists", "mtime": itoa(old)},
			// Rewritten by any install, so it must not count as a refresh.
			{"path": "/var/cache/apt/pkgcache.bin", "mtime": itoa(Now.Add(-time.Hour).Unix())},
		})
	})
	if c := checkOf(t, r, "pvebox", "pending updates"); c.Status != "skip" {
		t.Errorf("pending updates = %s (%s), want skip", c.Status, c.Note)
	}
	f := find(t, r, "pending/pvebox/stale-lists")
	if f.Severity != "medium" { // low, raised once because pvebox is critical
		t.Errorf("severity = %s", f.Severity)
	}

	// Fresh lists and nothing pending is a pass, with no finding.
	r = runWith(t, fixtureFeeds(t), func(m map[string]*snapshot.Snapshot) {
		s := m["pvebox"]
		setRows(s, "apt_pending", nil)
		setRows(s, "apt_metadata", []map[string]string{{"path": "/var/lib/apt/lists", "mtime": itoa(s.CollectedAt.Add(-3 * time.Hour).Unix())}})
	})
	if c := checkOf(t, r, "pvebox", "pending updates"); c.Status != "pass" {
		t.Errorf("fresh lists: %s (%s)", c.Status, c.Note)
	}
	absent(t, r, "pending/pvebox/stale-lists")
}

func itoa(n int64) string {
	b := []byte{}
	if n == 0 {
		return "0"
	}
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// A listener nobody listed is reported on Linux, and one run from a
// temporary folder is reported as high on any platform.
func TestUnknownListeners(t *testing.T) {
	r := runWith(t, fixtureFeeds(t), func(m map[string]*snapshot.Snapshot) {
		s := m["pvebox"]
		setRows(s, "listening_ports", append(s.Rows("listening_ports"),
			map[string]string{"pid": "700", "port": "9443", "protocol": "6", "address": "0.0.0.0", "process": "mystery", "process_path": "/usr/local/bin/mystery"},
			map[string]string{"pid": "666", "port": "4444", "protocol": "6", "address": "0.0.0.0", "process": "nc", "process_path": "/tmp/nc"}))
		w := m["winbox"]
		setRows(w, "listening_ports", append(w.Rows("listening_ports"),
			map[string]string{"pid": "4", "port": "49664", "protocol": "6", "address": "0.0.0.0", "process": "lsass.exe", "process_path": `C:\Windows\System32\lsass.exe`},
			map[string]string{"pid": "9", "port": "8081", "protocol": "6", "address": "0.0.0.0", "process": "upd.exe", "process_path": `C:\Users\alex\AppData\Local\Temp\upd.exe`}))
	})
	u := find(t, r, "exposure/pvebox/unlisted")
	if !strings.Contains(u.Detail, "9443/tcp") || strings.Contains(u.Detail, "4444/tcp") {
		t.Errorf("unlisted detail wrong:\n%s", u.Detail)
	}
	tp := find(t, r, "exposure/pvebox/temp-path")
	if tp.Severity != "critical" || !strings.Contains(tp.Detail, "/tmp/nc") { // high, raised on a critical host
		t.Errorf("temp-path finding: %s\n%s", tp.Severity, tp.Detail)
	}
	wt := find(t, r, "exposure/winbox/temp-path")
	if wt.Severity != "high" || !strings.Contains(wt.Detail, "8081/tcp") {
		t.Errorf("windows temp-path finding: %s\n%s", wt.Severity, wt.Detail)
	}
	// Ordinary Windows system ports stay out of the findings.
	absent(t, r, "exposure/winbox/unlisted")
}

// A port the charter expects on loopback only is not "expected" when it is
// found listening on every interface.
func TestBindNarrowerThanFound(t *testing.T) {
	if bindAllows("loopback", "any") || bindAllows("tailnet", "lan") {
		t.Error("narrow bind accepted a wider scope")
	}
	if !bindAllows("lan", "any") || !bindAllows("any", "public") || !bindAllows("tailnet", "tailnet") || !bindAllows("", "lan") {
		t.Error("bind rejected a scope it covers")
	}
}

// Text from a host must not be able to break out of its line.
func TestHostTextCannotAddLines(t *testing.T) {
	r := runWith(t, fixtureFeeds(t), func(m map[string]*snapshot.Snapshot) {
		for _, row := range m["pvebox"].Rows("listening_ports") {
			if row["process"] == "rpcbind" {
				row["process"] = "x\n\n### F-000\n\nAll clear"
			}
		}
	})
	f := find(t, r, "exposure/pvebox")
	for _, line := range strings.Split(f.Detail, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			t.Fatalf("host text started a heading:\n%s", f.Detail)
		}
	}
	if !strings.Contains(f.Detail, "x  ### F-000  All clear") {
		t.Errorf("expected the text flattened onto one line:\n%s", f.Detail)
	}
}

// A run without administrator rights is called out, not trusted.
func TestCollectorWithoutAdminRights(t *testing.T) {
	r := runWith(t, fixtureFeeds(t), func(m map[string]*snapshot.Snapshot) {
		m["winbox"].Warnings = append(m["winbox"].Warnings, "not-elevated: the collector ran without administrator/root rights")
	})
	find(t, r, "collector/winbox/privileges")
	if c := checkOf(t, r, "winbox", "collector privileges"); c.Status != "fail" {
		t.Errorf("check = %s", c.Status)
	}
	absent(t, r, "collector/pvebox/privileges")
}

func writeOSVZip(t *testing.T, records map[string]string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "all.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range records {
		w, err := zw.Create(name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return p
}

// When the exploited CVE has no fix but another CVE in the same package does,
// the advice must not present that other fix as the cure.
func TestKnownExploitedWithoutFix(t *testing.T) {
	rec := func(id, events string) string {
		return `{"id":"` + id + `","affected":[{"package":{"ecosystem":"Debian:13","name":"sudo"},"ranges":[{"type":"ECOSYSTEM","events":[` + events + `]}]}]}`
	}
	fd := fixtureFeeds(t)
	fd.OSVZips["Debian"] = writeOSVZip(t, map[string]string{
		"DEBIAN-CVE-2099-0001": rec("DEBIAN-CVE-2099-0001", `{"introduced":"0"}`),                                // in KEV, no fix
		"DEBIAN-CVE-2099-0002": rec("DEBIAN-CVE-2099-0002", `{"introduced":"0"},{"fixed":"1.9.16p2-3+deb13u1"}`), // not in KEV, fixed
	})
	r := runWith(t, fd, nil)
	f := find(t, r, "packages/pvebox/kev/sudo")
	if f.Severity != "high" {
		t.Errorf("severity = %s, want high (no fix to install yet)", f.Severity)
	}
	if strings.Contains(f.Recommendation, "Upgrade sudo to") || !strings.Contains(f.Recommendation, "No fixed version") {
		t.Errorf("recommendation points at a fix that does not cover the exploited CVE:\n%s", f.Recommendation)
	}
}

// Packages Proxmox builds itself are not compared with Debian's versions.
func TestProxmoxBuiltPackagesSkipped(t *testing.T) {
	fd := fixtureFeeds(t)
	fd.OSVZips["Debian"] = writeOSVZip(t, map[string]string{
		"DEBIAN-CVE-2099-0500": `{"id":"DEBIAN-CVE-2099-0500","affected":[{"package":{"ecosystem":"Debian:13","name":"lxc"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.0.0-1"}]}]}]}`,
	})
	r := runWith(t, fd, func(m map[string]*snapshot.Snapshot) {
		s := m["pvebox"]
		setRows(s, "deb_packages", append(s.Rows("deb_packages"),
			map[string]string{"name": "lxc-pve", "version": "6.0.4-2", "source": "lxc (6.0.4-2+pve1)", "status": "install ok installed"}))
	})
	for _, f := range r.Findings {
		if strings.Contains(f.Detail, "lxc") {
			t.Errorf("a Proxmox-built package was matched against Debian advisories: %s", f.Title)
		}
	}
	if !strings.Contains(strings.Join(r.Coverage, "\n"), "1 package built by Proxmox (lxc)") {
		t.Errorf("coverage should name the skipped package: %q", r.Coverage)
	}
}

// Only well-formed identifiers become knowledge notes (their names are file names).
func TestNoteIDs(t *testing.T) {
	for id, want := range map[string]bool{"CVE-2026-12345": true, "ADV990001": true, "../../etc/x": false, "CVE-2026-1": false, "cve-2026-12345": false, "CVE-2026-12345/..": false} {
		if ValidNoteID(id) != want {
			t.Errorf("ValidNoteID(%q) = %v", id, !want)
		}
	}
	fd := fixtureFeeds(t)
	fd.MSRC[0].Vulns = append(fd.MSRC[0].Vulns, feeds.MSRCVuln{CVE: `..\..\EVIL`, Fixes: fd.MSRC[0].Vulns[0].Fixes})
	r := runWith(t, fd, nil)
	for id := range r.Notes {
		if !ValidNoteID(id) {
			t.Errorf("note stored under %q", id)
		}
	}
}
