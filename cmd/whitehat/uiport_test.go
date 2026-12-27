package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// The page comes back on the port it had, so the browser still knows it; a
// port taken meanwhile gives way to a free one, which is then remembered.
func TestPageKeepsItsPort(t *testing.T) {
	env := t.TempDir()
	port := func(ln net.Listener) int { return ln.Addr().(*net.TCPAddr).Port }
	shut := func(a, b net.Listener) {
		a.Close()
		if b != nil {
			b.Close()
		}
	}
	ln, ln6, left, err := listenSteady(env, 0)
	if err != nil || left != 0 {
		t.Fatal(left, err)
	}
	first := port(ln)
	shut(ln, ln6)
	ln, ln6, left, err = listenSteady(env, 0)
	if err != nil || left != 0 {
		t.Fatal(left, err)
	}
	if port(ln) != first {
		t.Errorf("second start on %d, first on %d", port(ln), first)
	}
	// Still held: the next start takes another port, says which one it had to
	// leave, and remembers the new one.
	ln2, ln26, left, err := listenSteady(env, 0)
	if err != nil || left != first {
		t.Fatalf("left %d, want %d; %v", left, first, err)
	}
	other := port(ln2)
	shut(ln, ln6)
	shut(ln2, ln26)
	if other == first {
		t.Fatal("two pages on one port")
	}
	if b, _ := os.ReadFile(filepath.Join(env, portFile)); string(b) != strconv.Itoa(other)+"\n" {
		t.Errorf("remembered %q, want %d", b, other)
	}
}

// A link planted at the name the port is kept under is replaced and not
// followed: a page started as root would otherwise write into any file.
func TestPagePortFollowsNoLink(t *testing.T) {
	env, victim := t.TempDir(), filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(env, portFile)); err != nil {
		t.Skip("cannot make a symbolic link here:", err)
	}
	ln, ln6, _, err := listenSteady(env, 0)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	if ln6 != nil {
		ln6.Close()
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Errorf("written through the link: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(env, portFile)); string(b) != strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)+"\n" {
		t.Errorf("remembered %q", b)
	}
}
