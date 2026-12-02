package snapshot

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func sample(host string, at time.Time) *Snapshot {
	return &Snapshot{Schema: Schema, Host: host, CollectedAt: at, Platform: "linux",
		Tables: map[string]Table{"os_version": {Source: "osquery", Rows: []map[string]string{{"name": "Debian"}}}}}
}

func TestSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.json")
	at := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	if err := sample("a", at).Save(p); err != nil {
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.Host != "a" || !s.CollectedAt.Equal(at) || s.SHA256 == "" || s.First("os_version")["name"] != "Debian" {
		t.Errorf("round trip lost data: %+v", s)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v, want 0600", st.Mode().Perm())
		}
	}
	left, _ := filepath.Glob(filepath.Join(dir, "*.tmp"))
	if len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// A link planted where the snapshot will be written is replaced, and the
// file it points to is left alone.
func TestSaveDoesNotWriteThroughLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra rights on Windows")
	}
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("keep"), 0o600)
	p := filepath.Join(dir, "snap.json")
	if err := os.Symlink(victim, p); err != nil {
		t.Skip(err)
	}
	os.Symlink(victim, p+".tmp") // the old, predictable temporary name
	if err := sample("a", time.Now().UTC()).Save(p); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Errorf("the linked file was overwritten: %q", b)
	}
	if st, _ := os.Lstat(p); st.Mode()&os.ModeSymlink != 0 {
		t.Error("destination is still a link")
	}
}

// Windows PowerShell 5.1 writes UTF-16 when output is redirected.
func TestLoadUTF16(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.json")
	if err := sample("a", time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)).Save(p); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	u := utf16.Encode([]rune(string(b)))
	out := []byte{0xFF, 0xFE}
	for _, c := range u {
		out = binary.LittleEndian.AppendUint16(out, c)
	}
	os.WriteFile(p, out, 0o600)
	if s, err := Load(p); err != nil || s.Host != "a" {
		t.Fatalf("UTF-16 load: %v", err)
	}
}

func TestLoadLatest(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	sample("a", now.Add(-48*time.Hour)).Save(filepath.Join(dir, "a-old.json"))
	sample("a", now.Add(-2*time.Hour)).Save(filepath.Join(dir, "a-new.json"))
	sample("b", now.Add(2*time.Hour)).Save(filepath.Join(dir, "b-clock-ahead.json")) // within tolerance
	sample("c", now.Add(400*24*time.Hour)).Save(filepath.Join(dir, "c-future.json"))
	sample("c", now.Add(-time.Hour)).Save(filepath.Join(dir, "c-real.json"))
	os.WriteFile(filepath.Join(dir, "junk.json"), []byte("{nope"), 0o600)
	os.WriteFile(filepath.Join(dir, "extra.json"), []byte(`{"schema":"whitehat.snapshot/v1","host":"x","surprise":1}`), 0o600)

	got, problems, err := LoadLatest(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if !got["a"].CollectedAt.Equal(now.Add(-2 * time.Hour)) {
		t.Errorf("a: kept %v, want the newer file", got["a"].CollectedAt)
	}
	if got["b"] == nil {
		t.Error("b: a clock a few hours ahead should be tolerated")
	}
	// The future-dated file must not win, or it would look fresh forever.
	if !got["c"].CollectedAt.Equal(now.Add(-time.Hour)) {
		t.Errorf("c: kept %v, want the real file", got["c"].CollectedAt)
	}
	all := strings.Join(problems, "\n")
	for _, want := range []string{"c-future.json", "in the future", "junk.json", "extra.json"} {
		if !strings.Contains(all, want) {
			t.Errorf("problems lack %q: %s", want, all)
		}
	}
}
