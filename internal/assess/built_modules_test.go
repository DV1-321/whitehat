package assess

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/snapshot"
)

func TestSemverCompare(t *testing.T) {
	order := []string{"v0.0.0-20230101000000-aaaaaaaaaaaa", "v0.0.0-20240101000000-000000000000", "0.9.0", "v1.0.0-alpha", "v1.0.0-alpha.1", "v1.0.0-rc.1", "v1.0.0", "1.0.1", "v1.2.0", "v1.10.0", "v2.0.0+incompatible"}
	for i := range order {
		for j := range order {
			got, want := semverCompare(order[i], order[j]), 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got != want {
				t.Errorf("compare(%s, %s) = %d, want %d", order[i], order[j], got, want)
			}
		}
	}
	for in, want := range map[string]string{"go1.22.3": "1.22.3", "go1.21": "1.21.0", "go1.23rc1": "1.23.0-rc.1", "go1.27.4 X:foo": "1.27.4", "devel +abc": ""} {
		if got := goToolchainVersion(in); got != want {
			t.Errorf("toolchain %q = %q, want %q", in, got, want)
		}
	}
}

// A library inside a program that has a published weakness is a finding that
// names the program; one already at the fixed version is not.
func TestBuiltModules(t *testing.T) {
	fd := fixtureFeeds(t)
	zipPath := filepath.Join(t.TempDir(), "go.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	for name, body := range map[string]string{
		"GO-2099-0001.json": `{"id":"GO-2099-0001","aliases":["CVE-2099-7001"],"summary":"request smuggling in example.org/web","affected":[{"package":{"ecosystem":"Go","name":"example.org/web"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.4.0"}]}]}]}`,
		"GO-2099-0002.json": `{"id":"GO-2099-0002","aliases":["CVE-2099-7002"],"summary":"panic in net/http","affected":[{"package":{"ecosystem":"Go","name":"stdlib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.21.9"},{"introduced":"1.22.0-0"},{"fixed":"1.22.2"}]}]}]}`,
	} {
		w, _ := zw.Create(name)
		w.Write([]byte(body))
	}
	zw.Close()
	zf.Close()
	const key = "built/winbox/modules"
	run := func(withFeed bool, webVersion, compiler string) (*Finding, Check) {
		if withFeed {
			fd.OSVZips["Go"] = zipPath
		} else {
			delete(fd.OSVZips, "Go")
		}
		res := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
			const prog = `C:\Apps\srv\srv.exe`
			setRows(snaps["winbox"], "built", []map[string]string{{"path": prog, "format": "pe", "aslr": "yes", "dep": "yes", "go": compiler}})
			setRows(snaps["winbox"], "built_modules", []map[string]string{
				{"path": prog, "module": "example.org/web", "version": webVersion},
				{"path": prog, "module": "example.org/fine", "version": "v1.0.0"},
			})
		})
		var c Check
		for _, x := range res.Checks {
			if x.Host == "winbox" && x.Name == "libraries inside programs" {
				c = x
			}
		}
		for i, f := range res.Findings {
			if f.Key == key {
				return &res.Findings[i], c
			}
		}
		return nil, c
	}

	f, c := run(true, "v1.3.9", "go1.22.1")
	if f == nil {
		t.Fatalf("an affected library must be a finding; check %+v", c)
	}
	if f.Severity != "low" || !strings.Contains(f.Detail, "example.org/web v1.3.9 inside srv.exe") || !strings.Contains(f.Detail, "fixed in 1.4.0") ||
		!strings.Contains(f.Detail, "the Go standard library 1.22.1") || !strings.Contains(f.Detail, "does not say the program uses") {
		t.Errorf("finding: %s %q", f.Severity, f.Detail)
	}
	if strings.Join(f.CVEs, " ") != "CVE-2099-7001 CVE-2099-7002" || c.Status != "fail" {
		t.Errorf("CVEs %v, check %+v", f.CVEs, c)
	}
	// On Windows it carries winget's fix, as the finding of installed
	// programs does, and says so; it answers no other computer, so there is
	// no address to limit.
	if len(f.Fixes) != 1 || f.Fixes[0] != (Fix{"control", "program-updates"}) || !f.FixesPartial ||
		!strings.Contains(f.Recommendation, "whitehat fix -key built/winbox/modules") || !strings.Contains(f.Recommendation, "(srv.exe)") ||
		strings.Contains(f.Recommendation, "limit which addresses") || strings.Contains(f.Recommendation, "whitehat itself") {
		t.Errorf("fixes %+v partial %v: %s", f.Fixes, f.FixesPartial, f.Recommendation)
	}
	// At the fixed versions nothing is said against it.
	if f, c := run(true, "v1.4.0", "go1.22.2"); f != nil || c.Status != "pass" {
		t.Errorf("fixed versions became a finding (%v); check %+v", f != nil, c)
	}
	// Without the advisories the check says it did not look.
	if f, c := run(false, "v1.3.9", "go1.22.1"); f != nil || c.Status != "skip" {
		t.Errorf("without advisories: finding %v, check %+v", f != nil, c)
	}

	// whitehat's own program is not installed by winget: alone it carries no
	// fix and says to install whitehat's newest release; next to another
	// program it is named apart. The address advice names only the program
	// that answers other computers.
	fd.OSVZips["Go"] = zipPath
	find := func(rows []map[string]string, ports []map[string]string) *Finding {
		res := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
			setRows(snaps["winbox"], "built", rows)
			setRows(snaps["winbox"], "built_modules", nil)
			setRows(snaps["winbox"], "listening_ports", ports)
		})
		for i, f := range res.Findings {
			if f.Key == key {
				return &res.Findings[i]
			}
		}
		return nil
	}
	const wh, srv = `C:\Program Files\whitehat\whitehat.exe`, `C:\Apps\srv\srv.exe`
	own := map[string]string{"path": wh, "format": "pe", "go": "go1.22.1", "go_main": "whitehat"}
	other := map[string]string{"path": srv, "format": "pe", "go": "go1.22.1", "go_main": "example.org/srv"}
	if f := find([]map[string]string{own}, nil); f == nil || len(f.Fixes) != 0 || f.FixesPartial ||
		!strings.HasPrefix(f.Recommendation, "Install whitehat's newest release: whitehat.exe is whitehat itself") {
		t.Errorf("whitehat alone: %+v", f)
	}
	f = find([]map[string]string{own, other}, []map[string]string{
		{"process_path": srv, "address": "0.0.0.0", "port": "8080", "protocol": "6"},
		{"process_path": wh, "address": "127.0.0.1", "port": "47600", "protocol": "6"},
	})
	if f == nil || len(f.Fixes) != 1 || f.Severity != "medium" ||
		!strings.Contains(f.Recommendation, "Update the programs these libraries are inside (srv.exe)") ||
		!strings.Contains(f.Recommendation, "whitehat.exe is whitehat itself, which winget does not install") ||
		!strings.Contains(f.Recommendation, "limit which addresses may reach the program that answers other computers (srv.exe)") {
		t.Errorf("whitehat and another program: %+v", f)
	}

	// Linux carries no winget fix and the text says nothing of winget;
	// whitehat is named once, apart.
	res := runWith(t, fd, func(snaps map[string]*snapshot.Snapshot) {
		s := snaps["pvebox"]
		if s.Platform == "windows" {
			t.Fatal("the fixture pvebox is meant to be a Linux system")
		}
		setRows(s, "built", []map[string]string{
			{"path": "/usr/local/bin/whitehat", "format": "elf", "go": "go1.22.1", "go_main": "whitehat"},
			{"path": "/usr/sbin/srv", "format": "elf", "go": "go1.22.1", "go_main": "example.org/srv"},
		})
		setRows(s, "built_modules", nil)
	})
	var lin *Finding
	for i, x := range res.Findings {
		if x.Key == "built/pvebox/modules" {
			lin = &res.Findings[i]
		}
	}
	if lin == nil || len(lin.Fixes) != 0 || strings.Contains(lin.Recommendation, "winget") ||
		!strings.HasPrefix(lin.Recommendation, "Update the program itself (srv):") || strings.Count(lin.Recommendation, "whitehat") != 3 ||
		!strings.Contains(lin.Recommendation, "whitehat is whitehat itself: install whitehat's newest release.") {
		t.Errorf("linux: %+v", lin)
	}
}
