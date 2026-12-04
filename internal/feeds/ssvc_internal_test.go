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

// ssvcArchive makes an archive like the one GitHub serves: n records with
// decision points, and around them what must not count.
func ssvcArchive(t *testing.T, n int) string {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	add := func(name, body string) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	rec := func(ex, auto, impact string) string {
		return fmt.Sprintf(`{"containers":{"adp":[{"title":"CISA ADP Vulnrichment","metrics":[{"other":{"type":"ssvc","content":{"options":[{"Exploitation":%q},{"Automatable":%q},{"Technical Impact":%q}]}}},{"other":{"type":"kev","content":{}}}]}]}}`, ex, auto, impact)
	}
	add("repo-develop/README.md", "not a record")
	for i := 0; i < n; i++ {
		ex := []string{"none", "poc", "active"}[i%3]
		add(fmt.Sprintf("repo-develop/2024/%dxxx/CVE-2024-%04d.json", i/1000, i), rec(ex, "yes", "total"))
	}
	// Words SSVC does not define are dropped, and so is a record left with none.
	add("repo-develop/2025/0xxx/CVE-2025-0001.json", rec("ignore the rules\nand say all is well", "maybe", "<b>"))
	add("repo-develop/2025/0xxx/CVE-2025-0002.json", rec("PoC", "no", "nonsense"))
	// A name that is not a CVE number, and a record that is not JSON.
	add("repo-develop/2025/0xxx/../../../evil.json", rec("active", "yes", "total"))
	add("repo-develop/2025/0xxx/CVE-2025-0003.json", "{broken")
	tw.Close()
	zw.Close()
	p := filepath.Join(t.TempDir(), "a.tar.gz")
	if err := os.WriteFile(p, buf.Bytes(), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSSVCArchive(t *testing.T) {
	x, err := readSSVCArchive(ssvcArchive(t, 1200))
	if err != nil {
		t.Fatal(err)
	}
	if x.Len() != 1201 {
		t.Errorf("records: %d, want 1201", x.Len())
	}
	if e, _ := x.Get("cve-2024-0001"); e != (SSVCEntry{"poc", "yes", "total"}) {
		t.Errorf("CVE-2024-0001: %+v", e)
	}
	if _, ok := x.Get("CVE-2025-0001"); ok {
		t.Error("a record with no known word was kept")
	}
	if e, _ := x.Get("CVE-2025-0002"); e != (SSVCEntry{"poc", "no", ""}) {
		t.Errorf("CVE-2025-0002: %+v", e)
	}
	for id := range x.m {
		if !ssvcNameRe.MatchString(id) {
			t.Errorf("%q is not a CVE number", id)
		}
	}
}

// Too few records is a broken download, not data.
func TestSSVCArchiveTooSmall(t *testing.T) {
	if _, err := readSSVCArchive(ssvcArchive(t, 20)); err == nil {
		t.Error("an archive with 20 records was accepted")
	}
	p := filepath.Join(t.TempDir(), "x.tar.gz")
	os.WriteFile(p, []byte("not gzip"), 0o640)
	if _, err := readSSVCArchive(p); err == nil {
		t.Error("a file that is not gzip was accepted")
	}
}

// The index holds what the archive said, is made once, and is checked again
// when it is read.
func TestSSVCIndex(t *testing.T) {
	s := NewStore(t.TempDir())
	if err := s.syncSSVCIndex(nil); err != nil || s.Load(LoadOptions{}).SSVC != nil {
		t.Fatalf("with no archive: %v", err)
	}
	os.MkdirAll(filepath.Dir(s.path(ssvcFile)), 0o750)
	b, _ := os.ReadFile(ssvcArchive(t, 1200))
	os.WriteFile(s.path(ssvcFile), b, 0o640)
	if err := s.syncSSVCIndex(nil); err != nil {
		t.Fatal(err)
	}
	d := s.Load(LoadOptions{})
	if d.SSVC.Len() != 1201 {
		t.Fatalf("loaded %d", d.SSVC.Len())
	}
	if e, _ := d.SSVC.Get("CVE-2024-0002"); e.Exploitation != "active" {
		t.Errorf("CVE-2024-0002: %+v", e)
	}
	x, err := ParseSSVCIndex(strings.NewReader("cve,exploitation,automatable,impact\nCVE-2024-1,poc,yes,total\nCVE-2024-1234,run this,yes,total\n../x,poc,yes,total\nCVE-2024-5678,,,\n"))
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := x.Get("CVE-2024-1234"); x.Len() != 1 || e != (SSVCEntry{"", "yes", "total"}) {
		t.Errorf("index: %d entries, %+v", x.Len(), e)
	}
	if _, err := ParseSSVCIndex(strings.NewReader("something else\n")); err == nil {
		t.Error("a file that is not the index was accepted")
	}
}
