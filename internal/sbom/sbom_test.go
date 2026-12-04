package sbom

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"whitehat/internal/snapshot"
)

func rows(r ...map[string]string) snapshot.Table { return snapshot.Table{Rows: r} }

func TestCycloneDX(t *testing.T) {
	s := &snapshot.Snapshot{
		Host: "pc1", Platform: "windows", SHA256: strings.Repeat("ab", 32),
		CollectedAt: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC),
		Osquery:     snapshot.Osquery{Version: "5.24.1", SHA256: strings.Repeat("0F", 32)},
		Tables: map[string]snapshot.Table{
			"os_version": rows(map[string]string{"name": "Microsoft Windows 11 Pro", "version": "10.0.26100", "platform": "windows"}),
			"patches":    rows(map[string]string{"hotfix_id": "KB5050001"}, map[string]string{"hotfix_id": "KB5040002"}),
			"programs": rows(
				map[string]string{"name": "Zip Tool", "version": "24.08", "publisher": "A Maker"},
				map[string]string{"name": "Zip Tool", "version": "24.08", "publisher": "A Maker"}, // listed twice
				map[string]string{"name": "Bad\x1b[31mName\x00", "version": "1"},
				map[string]string{"name": "", "version": "9"},
			),
			"failed": {Error: "no such table", Rows: []map[string]string{{"name": "x"}}},
		},
	}
	b, n, err := CycloneDX(s, "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	again, _, _ := CycloneDX(s, "1.2.3")
	if !bytes.Equal(b, again) {
		t.Fatal("the same inventory gave two different documents")
	}
	var doc struct {
		BomFormat    string `json:"bomFormat"`
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Metadata     struct {
			Component struct{ Name, Type string } `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Type, Name, Version, Publisher, PURL string
			Ref                                  string `json:"bom-ref"`
			Hashes                               []struct{ Alg, Content string }
			Properties                           []struct{ Name, Value string }
		} `json:"components"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BomFormat != "CycloneDX" || doc.SpecVersion != "1.5" || len(doc.SerialNumber) != len("urn:uuid:")+36 || doc.Metadata.Component.Name != "pc1" {
		t.Fatalf("header: %+v", doc)
	}
	// Windows, two programs (the double once, the nameless not at all), osquery.
	if n != 4 || len(doc.Components) != 4 {
		t.Fatalf("%d components, want 4:\n%s", n, b)
	}
	seen := map[string]bool{}
	for _, c := range doc.Components {
		if seen[c.Ref] {
			t.Errorf("bom-ref %q twice", c.Ref)
		}
		seen[c.Ref] = true
		if strings.ContainsAny(c.Name, "\x1b\x00") {
			t.Errorf("control characters kept in %q", c.Name)
		}
		switch c.Name {
		case "osquery":
			if len(c.Hashes) != 1 || c.Hashes[0].Content != strings.Repeat("0f", 32) || c.PURL != "pkg:github/osquery/osquery@5.24.1" {
				t.Errorf("osquery: %+v", c)
			}
		case "Microsoft Windows 11 Pro":
			var kb []string
			for _, p := range c.Properties {
				if p.Name == "whitehat:update" {
					kb = append(kb, p.Value)
				}
			}
			if c.Type != "operating-system" || strings.Join(kb, " ") != "KB5040002 KB5050001" {
				t.Errorf("windows: %+v", c)
			}
		case "Zip Tool":
			if c.Version != "24.08" || c.Publisher != "A Maker" || c.Type != "application" {
				t.Errorf("program: %+v", c)
			}
		}
	}
}

func TestPackageURLs(t *testing.T) {
	s := &snapshot.Snapshot{Host: "srv", Platform: "linux", Tables: map[string]snapshot.Table{
		"os_version": rows(map[string]string{"name": "Debian GNU/Linux", "version": "12", "platform": "debian"}),
		"deb_packages": rows(
			map[string]string{"name": "libc6", "version": "1:2.36-9+deb12u9", "arch": "amd64", "status": "install ok installed"},
			map[string]string{"name": "gone", "version": "1", "status": "deinstall ok config-files"},
		),
		"rpm_packages": rows(map[string]string{"name": "bash", "version": "5.2", "release": "3.el9", "arch": "x86_64"}),
	}}
	comps, cut := Components(s)
	got := map[string]string{}
	for _, c := range comps {
		got[c.Name] = c.PURL
	}
	if cut != 0 || got["libc6"] != "pkg:deb/debian/libc6@1%3A2.36-9%2Bdeb12u9?arch=amd64" || got["bash"] != "pkg:rpm/bash@5.2-3.el9?arch=x86_64" {
		t.Errorf("package URLs: %v", got)
	}
	if _, ok := got["gone"]; ok {
		t.Error("a removed package is listed")
	}
}

// The Go modules compiled into a program are libraries no package list names.
func TestModulesInsidePrograms(t *testing.T) {
	s := &snapshot.Snapshot{Host: "srv", Platform: "linux", Tables: map[string]snapshot.Table{
		"built": rows(map[string]string{"path": "/usr/sbin/tool", "format": "elf", "go": "go1.22.3"}),
		"built_modules": rows(
			map[string]string{"path": "/usr/sbin/tool", "module": "golang.org/x/Crypto", "version": "v0.31.0"},
			map[string]string{"path": "/usr/bin/other", "module": "golang.org/x/Crypto", "version": "v0.31.0"},
			map[string]string{"path": "/usr/sbin/tool", "module": "standalone", "version": "v1.0.0"},
		),
	}}
	comps, _ := Components(s)
	got := map[string]Component{}
	for _, c := range comps {
		got[c.Name] = c
	}
	x := got["golang.org/x/Crypto"]
	if x.PURL != "pkg:golang/golang.org/x/crypto@v0.31.0" {
		t.Errorf("module package URL %q", x.PURL)
	}
	inside := 0
	for _, p := range x.Properties {
		if p.Name == "whitehat:inside" {
			inside++
		}
	}
	if inside != 2 {
		t.Errorf("a module inside two programs must name both: %+v", x.Properties)
	}
	if got["standalone"].PURL != "" {
		t.Errorf("a module path of one part has no package URL: %q", got["standalone"].PURL)
	}
	if got["Go standard library"].PURL != "pkg:golang/stdlib@1.22.3" {
		t.Errorf("standard library: %q", got["Go standard library"].PURL)
	}
}
