//go:build darwin

package restoretest

// These tests read made-up backups in the test's temporary folder; they never
// touch /Users/Shared or a real backup.

import (
	"os"
	"path/filepath"
	"testing"
)

func backupTree(t *testing.T, root, vol, content string) {
	t.Helper()
	d := filepath.Join(root, vol, "Users", "Shared")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, FileName), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestTMCopies(t *testing.T) {
	// APFS: the backup's own folder inside the mounted backup, then the volumes.
	root := filepath.Join(t.TempDir(), "2026-12-18-101500.backup")
	inner := filepath.Join(root, "2026-12-18-101500.backup")
	backupTree(t, inner, "Macintosh HD - Data", "from the backup")
	if err := os.MkdirAll(filepath.Join(inner, "Macintosh HD"), 0o755); err != nil {
		t.Fatal(err)
	}
	copies, err := tmCopies(root)
	if err != nil || len(copies) != 1 || string(copies[0]) != "from the backup" {
		t.Fatalf("%q %v", copies, err)
	}

	// HFS+: the volumes straight in the backup's folder.
	old := filepath.Join(t.TempDir(), "2026-12-18-101500")
	backupTree(t, old, "Macintosh HD", "older disk")
	if copies, err := tmCopies(old); err != nil || len(copies) != 1 || string(copies[0]) != "older disk" {
		t.Errorf("%q %v", copies, err)
	}

	// A link at the file's name, or for a folder on the way, is not followed.
	linked := filepath.Join(t.TempDir(), "2026-12-18-101500")
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("secret"), 0o600)
	d := filepath.Join(linked, "Macintosh HD - Data", "Users", "Shared")
	os.MkdirAll(d, 0o755)
	if err := os.Symlink(secret, filepath.Join(d, FileName)); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other")
	backupTree(t, other, "x", "elsewhere")
	os.MkdirAll(filepath.Join(linked, "Second"), 0o755)
	os.Symlink(filepath.Join(other, "x", "Users"), filepath.Join(linked, "Second", "Users"))
	os.Symlink(filepath.Join(other, "x"), filepath.Join(linked, "Third"))
	if copies, err := tmCopies(linked); err != nil || len(copies) != 0 {
		t.Errorf("followed a link: %q %v", copies, err)
	}

	if _, err := tmCopies(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("a backup that is not there")
	}
}
