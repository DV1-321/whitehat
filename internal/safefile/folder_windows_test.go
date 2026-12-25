//go:build go1.25

package safefile

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// asAdmin makes this test write the way a whitehat with administrator rights
// does, whatever rights the test itself runs with.
func asAdmin(t *testing.T) {
	t.Helper()
	old := elevated
	elevated = func() bool { return true }
	t.Cleanup(func() { elevated = old })
}

// junction makes link a junction to target: the link any account can make.
func junction(t *testing.T, link, target string) {
	t.Helper()
	cmd := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if out, err := exec.Command(cmd, "/d", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("cannot make a junction here: %v %s", err, out)
	}
}

func TestAdminWritesByHandle(t *testing.T) {
	asAdmin(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "a", "b", "note.json")
	if err := MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"one", "two"} { // the second replaces the first
		if err := Write(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if b, err := Read(p, 100); err != nil || string(b) != text {
			t.Fatalf("read %q, %v; want %q", b, err, text)
		}
	}
	f, err := Append(filepath.Join(dir, "a", "log"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("x")
	f.Close()
	if f, err = Append(filepath.Join(dir, "a", "log"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.WriteString("y")
	f.Close()
	if b, _ := os.ReadFile(filepath.Join(dir, "a", "log")); string(b) != "xy" {
		t.Fatalf("log holds %q", b)
	}
	if f, err := Create(filepath.Join(dir, "a", "log"), 0o600); err == nil {
		f.Close()
		t.Fatal("Create opened a file that was there")
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "a", "b"))
	if len(entries) != 1 {
		t.Fatalf("left %d files behind", len(entries))
	}
	if err := Swap(p, []byte("three"), 0o600, func() bool { return false }); err != ErrChanged {
		t.Fatalf("Swap: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "two" {
		t.Fatalf("Swap replaced the file: %q", b)
	}
}

// A folder on the way swapped for a junction leads a write made with
// administrator rights nowhere: not to the folder it points at, and not
// through a folder made new below it.
func TestAdminGoesThroughNoJunction(t *testing.T) {
	env, victim := t.TempDir(), t.TempDir()
	junction(t, filepath.Join(env, "reports"), victim)
	asAdmin(t)

	err := Write(filepath.Join(env, "reports", "note.json"), []byte("x"), 0o600)
	if err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Fatalf("Write through a junction: %v", err)
	}
	if f, err := Append(filepath.Join(env, "reports", "log"), 0o600); err == nil {
		f.Close()
		t.Fatal("Append went through a junction")
	}
	if err := MkdirAll(filepath.Join(env, "reports", "new", "deeper"), 0o755); err == nil {
		t.Fatal("MkdirAll went through a junction")
	}
	os.WriteFile(filepath.Join(victim, "secret"), []byte("s"), 0o600)
	if b, err := Read(filepath.Join(env, "reports", "secret"), 100); err == nil {
		t.Fatalf("Read went through a junction: %q", b)
	}
	if entries, _ := os.ReadDir(victim); len(entries) != 1 {
		t.Fatalf("the folder the junction points at now holds %d entries", len(entries))
	}

	// Without administrator rights the person's own links are theirs to use.
	elevated = func() bool { return false }
	if err := Write(filepath.Join(env, "reports", "note.json"), []byte("x"), 0o600); err != nil {
		t.Fatalf("the person's own write: %v", err)
	}
}

func TestLocal(t *testing.T) {
	for p, want := range map[string]bool{`C:\Users\x`: true, `d:\`: true, `\\server\share\x`: false, `\\?\C:\x`: false} {
		if got := local(p); got != want {
			t.Errorf("local(%q) = %v, want %v", p, got, want)
		}
	}
}

// A second name for a file elsewhere (a hard link) is not written to or read
// with administrator rights; Write gives the name a file of its own.
func TestAdminRefusesASecondName(t *testing.T) {
	dir, victim := second(t)
	asAdmin(t)
	p := filepath.Join(dir, "f")
	f, err := Append(p, 0o600)
	if err == nil {
		f.WriteString("more")
		f.Close()
		t.Fatal("Append opened a file with a second name")
	}
	if !strings.Contains(err.Error(), "second name") {
		t.Errorf("the refusal does not say why: %v", err)
	}
	if b, err := Read(p, 100); err == nil {
		t.Fatalf("Read went by a second name: %q", b)
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Fatalf("victim changed: %q", b)
	}
	if err := Write(p, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Fatalf("written into the other file: %q", b)
	}
	if b, err := Read(p, 100); err != nil || string(b) != "new" {
		t.Fatalf("read %q, %v", b, err)
	}
}
