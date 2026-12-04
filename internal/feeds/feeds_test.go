package feeds_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"whitehat/internal/debver"
	"whitehat/internal/feeds"
	"whitehat/internal/testutil"
)

func textSource(urls ...string) feeds.Source {
	return feeds.Source{
		Key: "test", URLs: urls, File: "test/data.txt", License: "CC0 1.0", MaxBytes: 64,
		Validate: func(p string) error {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(string(b), "GOOD") {
				return errors.New("not GOOD")
			}
			return nil
		},
	}
}

func TestFetchLifecycle(t *testing.T) {
	var body atomic.Value
	body.Store("GOOD v1")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b := body.Load().(string)
		etag := `"` + b + `"`
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		w.Write([]byte(b))
	}))
	defer srv.Close()
	st := feeds.NewStore(t.TempDir())
	ctx := context.Background()
	src := textSource(srv.URL)

	changed, err := st.Fetch(ctx, src, "test")
	if err != nil || !changed {
		t.Fatalf("first fetch: changed=%v err=%v", changed, err)
	}
	m, _ := st.ReadMeta(src.File)
	if m.SHA256 == "" || m.License != "CC0 1.0" || m.URL != srv.URL || m.Bytes != 7 {
		t.Fatalf("meta = %+v", m)
	}
	// Unchanged upstream: conditional request, 304, nothing rewritten.
	changed, err = st.Fetch(ctx, src, "test")
	if err != nil || changed {
		t.Fatalf("second fetch: changed=%v err=%v", changed, err)
	}
	// Upstream starts serving garbage: the good copy stays.
	body.Store("EVIL payload")
	if _, err := st.Fetch(ctx, src, "test"); err == nil {
		t.Fatal("expected validation failure")
	}
	b, _ := os.ReadFile(filepath.Join(st.Dir, "test", "data.txt"))
	if string(b) != "GOOD v1" {
		t.Fatalf("good copy was replaced: %q", b)
	}
	m2, _ := st.ReadMeta(src.File)
	if m2.LastError == "" || m2.SHA256 != m.SHA256 || m2.LastErrorAt == nil {
		t.Fatalf("meta after failure = %+v", m2)
	}
	// Too large: refused, good copy stays.
	body.Store("GOOD " + strings.Repeat("x", 100))
	if _, err := st.Fetch(ctx, src, "test"); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("expected size limit error, got %v", err)
	}
	// A real update is accepted and clears the error.
	body.Store("GOOD v2")
	changed, err = st.Fetch(ctx, src, "test")
	m3, _ := st.ReadMeta(src.File)
	if err != nil || !changed || m3.LastError != "" {
		t.Fatalf("update: changed=%v err=%v meta=%+v", changed, err, m3)
	}
}

func TestFetchFallback(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("GOOD mirror"))
	}))
	defer good.Close()
	st := feeds.NewStore(t.TempDir())
	src := textSource(bad.URL, good.URL)
	if _, err := st.Fetch(context.Background(), src, "test"); err != nil {
		t.Fatal(err)
	}
	m, _ := st.ReadMeta(src.File)
	if m.URL != good.URL {
		t.Fatalf("meta URL = %s, want the mirror", m.URL)
	}
}

func TestLoadFixtures(t *testing.T) {
	st := feeds.NewStore(testutil.BuildStore(t))
	d := st.Load(feeds.LoadOptions{MSRCMonths: 6})
	if len(d.Problems) > 0 {
		t.Fatal(d.Problems)
	}
	if e, ok := d.KEV.Get("cve-2099-0001"); !ok || e.Product != "Sudo" {
		t.Fatalf("KEV lookup = %+v %v", e, ok)
	}
	if s, ok := d.EPSS.Get("CVE-2099-0002"); !ok || s.Score != 0.35 || d.EPSS.ScoreDate == "" || d.EPSS.ModelVersion != "v2026.01.01" {
		t.Fatalf("EPSS = %+v %v %q", s, ok, d.EPSS.ScoreDate)
	}
	if len(d.MSRC) != 2 || d.MSRC[0].ID != "2026-Nov" {
		t.Fatalf("MSRC docs = %d, first %q", len(d.MSRC), d.MSRC[0].ID)
	}
	var v *feeds.MSRCVuln
	for i := range d.MSRC[0].Vulns {
		if d.MSRC[0].Vulns[i].CVE == "CVE-2099-1001" {
			v = &d.MSRC[0].Vulns[i]
		}
	}
	if v == nil || !v.Exploited || v.Severity != "Important" || len(v.Fixes) != 3 {
		t.Fatalf("CVE-2099-1001 = %+v", v)
	}
	if fb := v.Fixes[2].FixedBuilds; len(fb) != 1 || fb[0] != "10.0.26200.7100" {
		t.Fatalf("FixedBuild given as a list = %v", fb)
	}
	if age, ok := d.Age("kev", testutil.FetchedAt.Add(time.Hour)); !ok || age != time.Hour {
		t.Fatalf("age = %v %v", age, ok)
	}
	recs, err := d.OSVRecords(context.Background(), "Debian", func(e, n string) bool { return e == "Debian:13" && n == "openssl" })
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].ID != "DEBIAN-CVE-2099-0002" {
		t.Fatalf("openssl records = %d (withdrawn and other-release records must be skipped)", len(recs))
	}
}

func rec(events ...map[string]string) *feeds.OSVRecord {
	r := &feeds.OSVRecord{ID: "X"}
	var a feeds.OSVAffected
	a.Package.Ecosystem, a.Package.Name = "Debian:13", "p"
	a.Ranges = append(a.Ranges, struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	}{"ECOSYSTEM", events})
	r.Affected = []feeds.OSVAffected{a}
	return r
}

func ev(k, v string) map[string]string { return map[string]string{k: v} }

func TestOSVMatch(t *testing.T) {
	cases := []struct {
		r        *feeds.OSVRecord
		version  string
		affected bool
		fixed    string
	}{
		{rec(ev("introduced", "0"), ev("fixed", "1.2-3")), "1.2-2", true, "1.2-3"},
		{rec(ev("introduced", "0"), ev("fixed", "1.2-3")), "1.2-3", false, ""},
		{rec(ev("introduced", "0"), ev("fixed", "1.2-3")), "1.2-3+b1", false, ""},
		{rec(ev("introduced", "0")), "9.9", true, ""},
		{rec(ev("introduced", "2.0"), ev("fixed", "2.5")), "1.9", false, ""},
		{rec(ev("introduced", "2.0"), ev("fixed", "2.5")), "2.0", true, "2.5"},
		{rec(ev("introduced", "0"), ev("fixed", "1.0"), ev("introduced", "2.0"), ev("fixed", "3.0")), "1.5", false, ""},
		{rec(ev("introduced", "0"), ev("fixed", "1.0"), ev("introduced", "2.0"), ev("fixed", "3.0")), "2.5", true, "3.0"},
		{rec(ev("introduced", "0"), ev("fixed", "1.0"), ev("introduced", "2.0"), ev("fixed", "3.0")), "0.5", true, "1.0"},
		{rec(ev("introduced", "0"), ev("last_affected", "1.4")), "1.4", true, ""},
		{rec(ev("introduced", "0"), ev("last_affected", "1.4")), "1.5", false, ""},
		{rec(ev("fixed", "1:2.0"), ev("introduced", "0")), "1.9", true, "1:2.0"}, // unsorted events, epoch
	}
	for i, c := range cases {
		a, f, _ := c.r.Match("Debian:13", "p", c.version, debver.Compare)
		if a != c.affected || f != c.fixed {
			t.Errorf("case %d (%s): affected=%v fixed=%q, want %v %q", i, c.version, a, f, c.affected, c.fixed)
		}
	}
	if a, _, _ := cases[0].r.Match("Debian:12", "p", "1.0", debver.Compare); a {
		t.Error("a different release must not match")
	}
}

func TestEPSSRejectsGarbage(t *testing.T) {
	if _, err := feeds.ParseEPSS(strings.NewReader("not gzip")); err == nil {
		t.Fatal("expected an error")
	}
}

func TestEPSSRefusesAFileThatUnpacksTooFar(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte("cve,epss,percentile\n"))
	pad := bytes.Repeat([]byte("\n"), 1<<20)
	for i := 0; i < 260; i++ { // 260 MB of blank lines, a few hundred KB packed
		zw.Write(pad)
	}
	zw.Close()
	if _, err := feeds.ParseEPSS(&buf); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("want a refusal, got %v", err)
	}
}
