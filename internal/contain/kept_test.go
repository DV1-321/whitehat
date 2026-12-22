package contain

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// No other test of this package keeps a list: none may write to the real
// machine-wide folder.
func init() { forgets = false }

// forgetful makes this test's system one whose firewall forgets, with the
// list in a folder of the test's own.
func forgetful(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	of, od, oe, ot, on, op := forgets, keptDir, keptEnsure, keptTrusted, portsNow, portShut
	forgets, keptDir = true, func() string { return dir }
	keptEnsure, keptTrusted = func(string) error { return nil }, func(string) error { return nil }
	t.Cleanup(func() { forgets, keptDir, keptEnsure, keptTrusted, portsNow, portShut = of, od, oe, ot, on, op })
	return dir
}

func TestBlockComesBackAfterARestart(t *testing.T) {
	forgetful(t)
	env, f, now := t.TempDir(), newFake(), time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	bad, timed := ip("203.0.113.9"), ip("203.0.113.10")
	if _, err := Block(ctx, env, bad, Options{Sys: f}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := Block(ctx, env, timed, Options{Sys: f, For: time.Hour}, now); err != nil {
		t.Fatal(err)
	}
	// Nothing is missing: nothing is made.
	if done, err := Restore(ctx, env, Options{Sys: f}, now); err != nil || len(done.Blocks) != 0 {
		t.Fatalf("with every rule there: %v %v", done, err)
	}

	// The restart: the firewall has forgotten, the record still says blocked.
	f.rules, f.calls = map[string]Rule{}, nil
	later := now.Add(2 * time.Hour)
	done, err := Restore(ctx, env, Options{Sys: f}, later)
	if err != nil || len(done.Blocks) != 1 || done.Blocks[0] != bad {
		t.Fatalf("put back %v, %v; want only %s (the other's time is up)", done.Blocks, err, bad)
	}
	st, err := Status(ctx, env, f)
	if err != nil {
		t.Fatal(err)
	}
	var back Entry
	for _, e := range st.Blocks {
		if e.Address == bad.String() {
			back = e
		}
	}
	if !back.Confirmed || !strings.Contains(back.Note, "after a restart") {
		t.Fatalf("the record after putting back: %+v", back)
	}
	if k, _ := loadKept(); len(k.Blocks) != 1 || k.Blocks[0].Address != bad.String() {
		t.Fatalf("the list keeps %+v; the block whose time is up should have left it", k.Blocks)
	}

	// Undone, it stays off after the next restart.
	if _, err := Undo(ctx, env, &bad, f, later); err != nil {
		t.Fatal(err)
	}
	f.rules = map[string]Rule{}
	if done, err := Restore(ctx, env, Options{Sys: f}, later); err != nil || len(done.Blocks) != 0 {
		t.Fatalf("after undo: %v %v", done, err)
	}
}

// The record in the environment folder is the person's: writing a block into
// it must not have the hourly task make one.
func TestRestoreGoesByItsOwnListOnly(t *testing.T) {
	forgetful(t)
	env, f, now := t.TempDir(), newFake(), time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	a := ip("203.0.113.9")
	if err := save(env, record{Blocks: []Entry{entry(a, now, 0, "")}}, now); err != nil {
		t.Fatal(err)
	}
	if done, err := Restore(ctx, env, Options{Sys: f}, now); err != nil || len(done.Blocks) != 0 || len(f.calls) != 0 {
		t.Fatalf("made %v from the record alone (%v, %v)", done, err, f.calls)
	}
}

func TestRestoreRefusesAListOthersCouldWrite(t *testing.T) {
	dir := forgetful(t)
	f, now := newFake(), time.Now()
	if err := keepBlock(ip("203.0.113.9"), nil); err != nil {
		t.Fatal(err)
	}
	keptTrusted = func(string) error { return errors.New("anyone may write here") }
	if done, err := Restore(ctx, t.TempDir(), Options{Sys: f}, now); err == nil || len(done.Blocks) != 0 || len(f.calls) != 0 {
		t.Fatalf("acted on a list others could write: %v %v %v", done, err, f.calls)
	}
	keptTrusted = func(string) error { return nil }
	for _, text := range []string{`{"blocks":[{"address":"203.0.113.9; reboot"}]}`, `{"ports":[70000]}`, `not a list`} {
		os.WriteFile(filepath.Join(dir, KeptName), []byte(text), 0o644)
		if done, err := Restore(ctx, t.TempDir(), Options{Sys: f}, now); err == nil || len(done.Blocks)+len(done.Ports) != 0 || len(f.calls) != 0 {
			t.Fatalf("acted on %q: %v %v", text, done, err)
		}
	}
}

// An address that became this computer's own, its gateway, or a charter
// host's is not blocked again.
func TestRestoreChecksTheAddressAgain(t *testing.T) {
	forgetful(t)
	f, now := newFake(), time.Now()
	for _, a := range []string{"192.168.1.1", "192.168.1.20", "198.51.100.7"} {
		if err := keepBlock(ip(a), nil); err != nil {
			t.Fatal(err)
		}
	}
	done, err := Restore(ctx, t.TempDir(), Options{Sys: f, Never: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}, now)
	if err == nil || len(done.Blocks) != 0 || len(f.calls) != 0 {
		t.Fatalf("blocked again: %v (%v) %v", done.Blocks, err, f.calls)
	}
}

func TestPortsAreClosedAgainAfterARestart(t *testing.T) {
	forgetful(t)
	var closed, shut []int
	portsNow = func(context.Context) ([]int, error) { return closed, nil }
	portShut = func(_ context.Context, p int) (bool, error) { shut = append(shut, p); return false, nil }
	if err := keepPort(8080); err != nil {
		t.Fatal(err)
	}
	keepPort(9000)
	keepPort(8080)
	closed = []int{9000}
	done, err := Restore(ctx, t.TempDir(), Options{Sys: newFake()}, time.Now())
	if err != nil || !slices.Equal(done.Ports, []int{8080}) || !slices.Equal(shut, []int{8080}) {
		t.Fatalf("closed again %v (%v), ran %v; want only 8080", done.Ports, err, shut)
	}
	if err := forgetPort(8080); err != nil {
		t.Fatal(err)
	}
	if k, _ := loadKept(); !slices.Equal(k.Ports, []int{9000}) {
		t.Fatalf("the list keeps %v", k.Ports)
	}
}

// Where the firewall keeps its rules (Windows), no list is written.
func TestNoListWhereTheFirewallRemembers(t *testing.T) {
	dir := forgetful(t)
	forgets = false
	if err := keepBlock(ip("203.0.113.9"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, KeptName)); err == nil {
		t.Fatal("a list was written")
	}
}
