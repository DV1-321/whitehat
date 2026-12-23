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
	ln, ln6, err := listenSteady(env, 0)
	if err != nil {
		t.Fatal(err)
	}
	first := port(ln)
	shut(ln, ln6)
	ln, ln6, err = listenSteady(env, 0)
	if err != nil {
		t.Fatal(err)
	}
	if port(ln) != first {
		t.Errorf("second start on %d, first on %d", port(ln), first)
	}
	// Still held: the next start takes another port and remembers it.
	ln2, ln26, err := listenSteady(env, 0)
	if err != nil {
		t.Fatal(err)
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
