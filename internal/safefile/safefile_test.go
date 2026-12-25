package safefile

import (
	"os"
	"path/filepath"
	"strings"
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

// second gives a file in another folder a second name, f, in a folder that is
// written to: a hard link, which any account can make to a file it may write.
func second(t *testing.T) (dir, victim string) {
	t.Helper()
	dir, victim = t.TempDir(), filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(victim, filepath.Join(dir, "f")); err != nil {
		t.Skip("cannot make a hard link here:", err)
	}
	// Root does not mind a second name in a folder of its own, where nobody
	// else can have made one; this folder is another account's.
	if os.Geteuid() == 0 {
		if err := os.Chown(dir, 1, 1); err != nil {
			t.Fatal(err)
		}
	}
	return dir, victim
}

func TestAppendRefusesASecondName(t *testing.T) {
	dir, victim := second(t)
	f, err := Append(filepath.Join(dir, "f"), 0o600)
	if err == nil {
		f.WriteString("more")
		f.Close()
		t.Fatal("opened a file with a second name for appending")
	}
	if !strings.Contains(err.Error(), "second name") || !strings.Contains(err.Error(), "nothing was written") {
		t.Errorf("the refusal does not say why: %v", err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Fatalf("victim changed: %q", b)
	}
	// A plain file with one name is appended to as before.
	for _, want := range []string{"a", "ab"} {
		f, err := Append(filepath.Join(dir, "log"), 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(want[len(want)-1:])
		f.Close()
		if b, _ := os.ReadFile(filepath.Join(dir, "log")); string(b) != want {
			t.Fatalf("log holds %q, want %q", b, want)
		}
	}
}

// Write takes the name away from the other file; it does not write into it.
func TestWriteReplacesASecondName(t *testing.T) {
	dir, victim := second(t)
	if err := Write(filepath.Join(dir, "f"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Fatalf("written into the other file: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "f")); string(b) != "new" {
		t.Fatalf("got %q", b)
	}
	if f, err := Create(filepath.Join(dir, "f"), 0o600); err == nil {
		f.Close()
		t.Fatal("Create opened a file that was there")
	}
}
