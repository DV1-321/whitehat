package setup

import (
	"archive/zip"
	"bytes"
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

	b, err := Fetch(context.Background(), srv.Client(), srv.URL, hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != string(body) {
		t.Fatalf("got %q", b)
	}

	b, err = Fetch(context.Background(), srv.Client(), srv.URL, strings.Repeat("0", 64))
	if err == nil || !strings.Contains(err.Error(), "mismatch") || b != nil {
		t.Fatalf("want a mismatch error and no bytes, got %v, %d bytes", err, len(b))
	}
}

func TestOsqueryiFromTakesOnlyThatFile(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range map[string]string{
		"../../evil.exe": "evil",
		"osquery-5.24.1.windows_x86_64/Program Files/osquery/osqueryi.exe": "the shell",
		"osquery-5.24.1.windows_x86_64/Program Files/osquery/osqueryd.exe": "the daemon",
	} {
		w, _ := zw.Create(name)
		w.Write([]byte(content))
	}
	zw.Close()

	got, err := OsqueryiFrom(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "the shell" {
		t.Fatalf("got %q", got)
	}

	var empty bytes.Buffer
	zip.NewWriter(&empty).Close()
	if _, err := OsqueryiFrom(empty.Bytes()); err == nil {
		t.Fatal("want an error when osqueryi.exe is missing")
	}
	if _, err := OsqueryiFrom([]byte("not a zip")); err == nil {
		t.Fatal("want an error for something that is not an archive")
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
