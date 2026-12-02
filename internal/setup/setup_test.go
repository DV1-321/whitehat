package setup

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDownloadChecksHash(t *testing.T) {
	body := []byte("archive bytes")
	sum := sha256.Sum256(body)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	dir := t.TempDir()

	good := filepath.Join(dir, "good.zip")
	if err := Download(context.Background(), srv.Client(), srv.URL, hex.EncodeToString(sum[:]), good); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(good); string(b) != string(body) {
		t.Fatalf("saved %q", b)
	}

	bad := filepath.Join(dir, "bad.zip")
	err := Download(context.Background(), srv.Client(), srv.URL, strings.Repeat("0", 64), bad)
	if err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("want a mismatch error, got %v", err)
	}
	if _, err := os.Stat(bad); !os.IsNotExist(err) {
		t.Fatal("a file with the wrong hash was left on disk")
	}
}

func TestExtractOsqueryiTakesOnlyThatFile(t *testing.T) {
	dir := t.TempDir()
	zp := filepath.Join(dir, "a.zip")
	f, err := os.Create(zp)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, content := range map[string]string{
		"../../evil.exe": "evil",
		"osquery-5.24.1.windows_x86_64/Program Files/osquery/osqueryi.exe": "the shell",
		"osquery-5.24.1.windows_x86_64/Program Files/osquery/osqueryd.exe": "the daemon",
	} {
		w, _ := zw.Create(name)
		w.Write([]byte(content))
	}
	zw.Close()
	f.Close()

	out := filepath.Join(dir, "out", "osqueryi.exe")
	os.Mkdir(filepath.Dir(out), 0o755)
	if err := ExtractOsqueryi(zp, out); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != "the shell" {
		t.Fatalf("got %q", b)
	}
	if entries, _ := os.ReadDir(filepath.Dir(out)); len(entries) != 1 {
		t.Fatalf("expected one file, found %d", len(entries))
	}
	if _, err := os.Stat(filepath.Join(dir, "evil.exe")); !os.IsNotExist(err) {
		t.Fatal("an entry was written outside the target")
	}

	empty := filepath.Join(dir, "empty.zip")
	f, _ = os.Create(empty)
	zip.NewWriter(f).Close()
	f.Close()
	if err := ExtractOsqueryi(empty, out); err == nil {
		t.Fatal("want an error when osqueryi.exe is missing")
	}
}

func TestReplaceFile(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "sub", "whitehat.exe")
	if err := ReplaceFile(dst, []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFile(dst, []byte("v2")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "v2" {
		t.Fatalf("got %q", b)
	}
	for _, leftover := range []string{dst + ".old", dst + ".new"} {
		if _, err := os.Stat(leftover); !os.IsNotExist(err) {
			t.Fatalf("%s was left behind", leftover)
		}
	}
}
