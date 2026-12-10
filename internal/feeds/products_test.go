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
		{"Microsoft Build of OpenJDK  17.0.21.0.2+1 (x64)", "17.0.21.21", "java", "17.0.21"},
		{"Java 8 Update 431 (64-bit)", "8.0.4310.10", "java", "8.0.431"},
		{"Eclipse Temurin JDK with Hotspot 21.0.5+11 (x64)", "21.0.5.11", "java", "21.0.5"},
	} {
		p, v, ok := InstalledProduct(c.name, c.version)
		if !ok || p.ID != c.id || v != c.v {
			t.Errorf("%q %q: got %q %q %v, want %q %q", c.name, c.version, p.ID, v, ok, c.id, c.v)
		}
	}
	for _, name := range []string{"Python 3.12.10 Core Interpreter (64-bit)", "Python Launcher", "GitHub Desktop", "Git LFS", "JavaScript Tools", "Google Chrome Helper", "7-Zip", "Microsoft 365 - en-us"} {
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
		a.Versions = append(a.Versions, struct {
			Version         string `json:"version"`
			Status          string `json:"status"`
			LessThan        string `json:"lessThan"`
			LessThanOrEqual string `json:"lessThanOrEqual"`
		}{v[0], v[1], v[2], v[3]})
	}
	return a
}

// Only the ways of writing versions that can be compared are read.
func TestProductRanges(t *testing.T) {
	id, r := productRanges(affected("RARLAB", "WinRAR", [4]string{"0", "affected", "7.23", ""}))
	if id != "winrar" || len(r) != 1 || r[0] != (Range{Lt: "7.23"}) {
		t.Errorf("winrar: %q %+v", id, r)
	}
	_, r = productRanges(affected("Wireshark Foundation", "Wireshark", [4]string{">=4.0.0, <4.0.6", "affected", "", ""}, [4]string{"<= 3.6.14", "affected", "", ""}, [4]string{"4.2.0", "unaffected", "", ""}))
	if len(r) != 2 || r[0] != (Range{From: "4.0.0", Lt: "4.0.6"}) || r[1] != (Range{Le: "3.6.14"}) {
		t.Errorf("wireshark: %+v", r)
	}
	// Ends that are no version, a start with no end, words: left out.
	_, r = productRanges(affected("Google", "Chrome",
		[4]string{"16.0.1", "affected", "https://example.invalid/releases", ""},
		[4]string{"0", "affected", "*", ""},
		[4]string{">= 5.0", "affected", "", ""},
		[4]string{"all versions", "affected", "", ""},
		[4]string{"unspecified", "affected", "", ""},
		[4]string{"1.2.3", "affected", "", ""}))
	if len(r) != 1 || r[0] != (Range{Eq: "1.2.3"}) {
		t.Errorf("unreadable entries were kept: %+v", r)
	}
	if id, r := productRanges(affected("bx33661", "Wireshark-MCP", [4]string{"<= 1.1.5", "affected", "", ""})); id != "" || r != nil {
		t.Errorf("a product that only shares a word was taken: %q %+v", id, r)
	}
	if id, _ := productRanges(affected("mozilla", "firefox_esr", [4]string{"0", "affected", "140.1", ""})); id != "firefox-esr" {
		t.Errorf("firefox_esr: %q", id)
	}
	_, r = productRanges(affected("Oracle Corporation", "Oracle Java SE", [4]string{"Oracle Java SE: 8u511", "affected", "", ""}, [4]string{"8u511-perf", "affected", "", ""}, [4]string{"17.0.21", "affected", "", ""}))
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
	yes(mixed, "3.13.16", "", two)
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
	tw.Close()
	zw.Close()

	s := NewStore(t.TempDir())
	os.MkdirAll(filepath.Dir(s.path(ssvcFile)), 0o750)
	if err := os.WriteFile(s.path(ssvcFile), buf.Bytes(), 0o640); err != nil {
		t.Fatal(err)
	}
	// Load makes the index from the archive that is already there.
	d := s.Load(LoadOptions{})
	if d.Products.Len() != 2 || d.SSVC.Len() != 1101 {
		t.Fatalf("loaded %d records about programs and %d decision points; problems: %v", d.Products.Len(), d.SSVC.Len(), d.Problems)
	}
	z := d.Products.For("7-zip")
	if len(z) != 1 || z[0].CVE != "CVE-2026-10001" || z[0].Severity != "high" || z[0].Title == "" || len(z[0].Ranges) != 1 {
		t.Errorf("7-zip: %+v", z)
	}
	if g := d.Products.For("git"); len(g) != 1 || g[0].Severity != "" || g[0].Ranges[0] != (Range{Lt: "2.56.1"}) || g[0].Title == "" {
		t.Errorf("git: %+v", g)
	}

	// An index for another list of programs is refused and made again.
	os.WriteFile(s.path(productIndex), []byte("{\"catalog\":0}\n{\"cve\":\"CVE-2026-0001\",\"product\":\"7-zip\",\"ranges\":[{\"lt\":\"1\"}]}\n"), 0o640)
	if s.productIndexCurrent() {
		t.Error("an index of another catalog counts as current")
	}
	if d := s.Load(LoadOptions{}); d.Products.Len() != 2 {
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
