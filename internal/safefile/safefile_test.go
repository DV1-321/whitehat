package safefile

import (
	"os"
	"path/filepath"
	"testing"
)

func plant(t *testing.T) (dir, victim string) {
	t.Helper()
	dir, victim = t.TempDir(), filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "f")); err != nil {
		t.Skip("cannot make a symbolic link here:", err)
	}
	return dir, victim
}

func TestWriteReplacesAPlantedLink(t *testing.T) {
	dir, victim := plant(t)
	if err := Write(filepath.Join(dir, "f"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Fatalf("written through the link: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "f")); string(b) != "new" {
		t.Fatalf("got %q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("left %d files behind", len(entries))
	}
}

func TestAppendRefusesAPlantedLink(t *testing.T) {
	dir, victim := plant(t)
	if f, err := Append(filepath.Join(dir, "f"), 0o600); err == nil {
		f.Close()
		t.Fatal("opened a link for appending")
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Fatalf("victim changed: %q", b)
	}
	f, err := Append(filepath.Join(dir, "log"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
}
