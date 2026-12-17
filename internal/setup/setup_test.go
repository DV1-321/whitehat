package setup

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

// A page or a Fix this window left open since an earlier update keeps that
// copy (now named .old) running; it can be neither deleted nor replaced, and
// the update must go ahead anyway. An open file stands in for the running
// program: on Windows it cannot be deleted either.
func TestReplaceFileWhileAnOlderCopyRuns(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "whitehat.exe")
	for name, content := range map[string]string{dst + ".old": "v0", dst: "v1", dst + ".old-x": "not an older copy"} {
		if err := os.WriteFile(name, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	held, err := os.Open(dst + ".old")
	if err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFile(dst, []byte("v2")); err != nil {
		held.Close()
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "v2" {
		t.Fatalf("got %q", b)
	}
	if runtime.GOOS == "windows" {
		if b, _ := os.ReadFile(dst + ".old"); string(b) != "v0" {
			t.Fatalf("the copy in use was touched: %q", b)
		}
	}
	held.Close()

	// Once nothing uses them, the next update removes every older copy.
	if err := ReplaceFile(dst, []byte("v3")); err != nil {
		t.Fatal(err)
	}
	if left := OldCopies(dst); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
	if _, err := os.Stat(dst + ".old-x"); err != nil {
		t.Fatal("a file that is not an older copy was removed")
	}
}

func TestReplaceFilePutsTheInstalledOneBack(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "whitehat.exe")
	if err := os.WriteFile(dst, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A folder with a file in it where the new copy must be written.
	if err := os.MkdirAll(filepath.Join(dst+".new", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFile(dst, []byte("v2")); err == nil {
		t.Fatal("want an error when the new copy cannot be written")
	}
	if b, _ := os.ReadFile(dst); string(b) != "v1" {
		t.Fatalf("the installed copy was not put back: %q", b)
	}
}

// A power cut between the two renames leaves no whitehat.exe, only the copy
// moved aside. The next install must not remove that copy before the new one
// is whole.
func TestReplaceFileKeepsTheLastCopyUntilTheNewOneIsWhole(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "whitehat.exe")
	if err := os.WriteFile(dst+".old", []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dst+".new", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFile(dst, []byte("v2")); err == nil {
		t.Fatal("want an error when the new copy cannot be written")
	}
	if b, _ := os.ReadFile(dst + ".old"); string(b) != "v1" {
		t.Fatalf("the only copy left is gone: %q", b)
	}
	os.RemoveAll(dst + ".new")
	if err := ReplaceFile(dst, []byte("v2")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "v2" || len(OldCopies(dst)) != 0 {
		t.Fatalf("got %q, older copies %v", b, OldCopies(dst))
	}
}

// A program that is running cannot be replaced in place on Windows; it is
// moved aside and goes on.
func TestReplaceARunningProgram(t *testing.T) {
	if os.Getenv("WHITEHAT_TEST_RUNS") == "1" {
		os.Stdout.WriteString("up\n")
		io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "whitehat.exe")
	if err := os.WriteFile(dst, self, 0o755); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(dst, "-test.run=TestReplaceARunningProgram")
	c.Env = append(os.Environ(), "WHITEHAT_TEST_RUNS=1")
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	io.ReadFull(out, make([]byte, 3))
	if err := ReplaceFile(dst, []byte("v2")); err != nil {
		t.Error(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "v2" {
		t.Errorf("not replaced: %d bytes", len(b))
	}
	in.Close()
	if err := c.Wait(); err != nil {
		t.Errorf("the running copy did not go on: %v", err)
	}
	if err := ReplaceFile(dst, []byte("v3")); err != nil || len(OldCopies(dst)) != 0 {
		t.Errorf("afterwards: %v, older copies %v", err, OldCopies(dst))
	}
}

// A virus scanner, or any program of an account that may read the folder, can
// have the new file open, and the one moved aside too, so that Windows renames
// neither. There must be a whole program at the name all the same.
func TestReplaceFileWhileItsFilesAreHeldOpen(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("elsewhere an open file can be renamed")
	}
	data := bytes.Repeat([]byte("v2"), 1<<20)
	// hold opens a file as soon as it is there, and keeps it open.
	hold := func(path string, stop, done chan struct{}) {
		defer close(done)
		for {
			if f, err := os.Open(path); err == nil {
				<-stop
				f.Close()
				return
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}
	for name, there := range map[string]map[string]string{
		"a first install":                       {},
		"after a power cut between the renames": {".old": "v1"},
		"a program that runs":                   {"": "v1"},
	} {
		t.Run(name, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "whitehat.exe")
			for end, content := range there {
				os.WriteFile(dst+end, []byte(content), 0o755)
			}
			stop := make(chan struct{})
			var waits []chan struct{}
			for _, end := range []string{".new", ".old"} {
				if there[end] != "" {
					continue
				}
				done := make(chan struct{})
				waits = append(waits, done)
				go hold(dst+end, stop, done)
			}
			if there[""] != "" {
				// What runs can be renamed and not replaced.
				f, err := openToRename(dst)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
			}
			err := ReplaceFile(dst, data)
			b, _ := os.ReadFile(dst)
			close(stop)
			for _, done := range waits {
				<-done
			}
			if err != nil || !bytes.Equal(b, data) {
				t.Errorf("%v; %d bytes at the name, want %d", err, len(b), len(data))
			}
		})
	}
}
