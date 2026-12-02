// Package testutil builds a feed store from the readable fixtures in
// testdata/feeds-src, so tests never touch the network.
package testutil

import (
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"

	"whitehat/internal/feeds"
)

// Root is the repository root.
func Root() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

// FetchedAt is the fixed download time recorded for fixture feeds.
var FetchedAt = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

// BuildStore writes a complete feed store into a temporary directory.
func BuildStore(t *testing.T) string {
	t.Helper()
	src := filepath.Join(Root(), "testdata", "feeds-src")
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(s feeds.Source, data []byte) {
		p := filepath.Join(dir, filepath.FromSlash(s.File))
		must(os.MkdirAll(filepath.Dir(p), 0o755))
		must(os.WriteFile(p, data, 0o644))
		sum := sha256.Sum256(data)
		m := feeds.Meta{Source: s.Key, URL: s.URLs[0], FetchedAt: FetchedAt, CheckedAt: FetchedAt,
			SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(data)), License: s.License, LicenseURL: s.LicenseURL, Terms: s.Terms}
		b, _ := json.MarshalIndent(m, "", " ")
		must(os.WriteFile(p+".meta.json", b, 0o644))
	}
	kev, err := os.ReadFile(filepath.Join(src, "kev", "known_exploited_vulnerabilities.json"))
	must(err)
	write(feeds.KEVSource(), kev)

	csv, err := os.ReadFile(filepath.Join(src, "epss.csv"))
	must(err)
	gzPath := filepath.Join(dir, "tmp.gz")
	f, err := os.Create(gzPath)
	must(err)
	zw := gzip.NewWriter(f)
	_, err = zw.Write(csv)
	must(err)
	must(zw.Close())
	must(f.Close())
	gz, err := os.ReadFile(gzPath)
	must(err)
	os.Remove(gzPath)
	write(feeds.EPSSSource(), gz)

	osvSrc, _ := feeds.OSVSource("Debian")
	zipPath := filepath.Join(dir, "tmp.zip")
	zf, err := os.Create(zipPath)
	must(err)
	zwr := zip.NewWriter(zf)
	names, err := filepath.Glob(filepath.Join(src, "osv", "*.json"))
	must(err)
	sort.Strings(names)
	for _, n := range names {
		b, err := os.ReadFile(n)
		must(err)
		w, err := zwr.Create(filepath.Base(n))
		must(err)
		_, err = w.Write(b)
		must(err)
	}
	must(zwr.Close())
	must(zf.Close())
	zb, err := os.ReadFile(zipPath)
	must(err)
	os.Remove(zipPath)
	write(osvSrc, zb)

	for _, id := range []string{"2026-Oct", "2026-Nov"} {
		b, err := os.ReadFile(filepath.Join(src, "msrc", id+".json"))
		must(err)
		write(feeds.MSRCDocSource(id), b)
	}
	b, err := os.ReadFile(filepath.Join(src, "msrc", "updates.json"))
	must(err)
	write(feeds.MSRCUpdatesSource(), b)
	return dir
}
