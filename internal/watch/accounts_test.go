package watch

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// A new account is a warning; the alarm test's account is noted and is no
// sign; a new administrator is one sign, not two.
func TestNewAccount(t *testing.T) {
	users := func(names ...string) snapshot.Table {
		r := rows{{"uid": "500", "username": "Administrator"}, {"uid": "1001", "username": "alex"}}
		for i, n := range names {
			r = append(r, map[string]string{"uid": string(rune('0'+i)) + "1002", "username": n})
		}
		return snapshot.Table{Rows: r}
	}
	w := &Watcher{}
	if r := w.Check(snap(map[string]snapshot.Table{"users": users()}), t0); len(r.Signs) != 0 {
		t.Fatalf("baseline: %+v", r)
	}
	r := w.Check(snap(map[string]snapshot.Table{"users": users("helpdesk")}), t0.Add(time.Minute))
	if keys(r) != "new-account" || r.Level != 1 || r.Signs[0].Detail != "helpdesk" || len(r.Alarm) != 0 {
		t.Fatalf("new account: %+v", r)
	}
	// The alarm test's account while its test runs.
	w = &Watcher{}
	w.Check(snap(map[string]snapshot.Table{"users": users()}), t0)
	w.Drill = "wh-test-a1b2c3"
	r = w.Check(snap(map[string]snapshot.Table{"users": users("WH-TEST-A1B2C3")}), t0.Add(time.Minute))
	if len(r.Signs) != 0 || strings.Join(r.Drill, ",") != "wh-test-a1b2c3" {
		t.Fatalf("alarm test account: %+v", r)
	}
	// Left behind after its test: a new account like any other.
	w.Drill = ""
	if r = w.Check(snap(map[string]snapshot.Table{"users": users("wh-test-a1b2c3")}), t0.Add(2*time.Minute)); keys(r) != "new-account" || len(r.Drill) != 0 {
		t.Fatalf("left behind: %+v", r)
	}
	// A new administrator account: the one sign new-admin.
	w = &Watcher{}
	w.Check(snap(map[string]snapshot.Table{"users": users()}), t0)
	r = w.Check(snap(map[string]snapshot.Table{"users": users("support"), "admins": {Rows: rows{{"username": "alex"}, {"username": "support"}}}}), t0.Add(time.Minute))
	if keys(r) != "new-admin" || r.Level != 1 {
		t.Fatalf("new administrator: %+v", r)
	}
	// Accounts programs make for themselves on Linux and macOS are no sign.
	for _, c := range []struct {
		platform string
		row      map[string]string
		want     bool
	}{
		{"linux", map[string]string{"uid": "998", "username": "systemd-oom"}, false},
		{"linux", map[string]string{"uid": "1002", "username": "eve"}, true},
		{"linux", map[string]string{"uid": "65534", "username": "nobody"}, false},
		{"darwin", map[string]string{"uid": "299", "username": "_cvms"}, false},
		{"darwin", map[string]string{"uid": "502", "username": "eve"}, true},
		{"windows", map[string]string{"uid": "1003", "username": "eve"}, true},
		{"windows", map[string]string{"uid": "1003", "username": ""}, false},
	} {
		if got := personAccount(c.platform, c.row); got != c.want {
			t.Errorf("%s %v: %v", c.platform, c.row, got)
		}
	}
}

// A connection with a listed address is an alarm by itself, open at the start
// or not; with Block it is blocked once per address, and what was done is in
// the record.
func TestBadAddress(t *testing.T) {
	listed := netip.MustParseAddr("203.0.113.9")
	bad := func(a netip.Addr) (Listed, bool) { return Listed{Words: "feodo", Botnet: true}, a == listed }
	conns := snapshot.Table{Rows: rows{
		{"remote_address": "203.0.113.9", "remote_port": "443", "process": "evil.exe"},
		{"remote_address": "::ffff:203.0.113.9", "remote_port": "8080", "process": "evil.exe"},
		{"remote_address": "198.51.100.1", "remote_port": "443", "process": "browser.exe"},
	}}
	w := &Watcher{Bad: bad}
	r := w.Check(snap(map[string]snapshot.Table{"connections": conns}), t0)
	if keys(r) != "bad-address" || strings.Join(r.Alarm, ",") != "bad-address" || len(r.Bad) != 1 || r.Bad[0] != listed ||
		r.Signs[0].Detail != "203.0.113.9 (feodo, by evil.exe)" {
		t.Fatalf("listed address: %+v", r)
	}
	if r = (&Watcher{}).Check(snap(map[string]snapshot.Table{"connections": conns}), t0); len(r.Signs) != 0 {
		t.Fatalf("no list loaded: %+v", r)
	}

	for _, c := range []struct {
		name   string
		dry    bool
		block  bool
		action string
	}{
		{name: "blocks", block: true, action: "blocked 203.0.113.9"},
		{name: "no block", action: "a known attacker address and the owner was told"},
		{name: "dry run", dry: true, block: true, action: "would have been blocked"},
	} {
		env := t.TempDir()
		var asked []netip.Addr
		opt := Options{
			Env: env, Host: "pc", Once: true, DryRun: c.dry, Elevated: true, Out: &bytes.Buffer{},
			Now: func() time.Time { return t0 },
			Collect: func(context.Context) (*snapshot.Snapshot, error) {
				return snap(map[string]snapshot.Table{"connections": conns}), nil
			},
			Rules: func() (charter.Rules, error) {
				return charter.Rules{EmergencyIsolation: "auto", Containment: "auto"}, nil
			},
			Isolate: func(context.Context) error { t.Error("one sign cut the network"); return nil },
			Bad:     bad,
		}
		if c.block {
			opt.Block = func(_ context.Context, a netip.Addr) string { asked = append(asked, a); return "blocked " + a.String() }
		}
		if err := Run(context.Background(), opt); err != nil {
			t.Fatal(err)
		}
		alerts := Alerts(env, 10)
		if len(alerts) != 1 || !strings.Contains(alerts[0].Action, c.action) || alerts[0].Level != 1 {
			t.Errorf("%s: %+v", c.name, alerts)
		}
		if want := c.block && !c.dry; (len(asked) == 1) != want {
			t.Errorf("%s: asked to block %v", c.name, asked)
		}
	}

	// Once per address while the watch runs.
	w = &Watcher{}
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if a := w.untried([]netip.Addr{listed}, t0); len(a) != 1 {
		t.Fatal("first")
	}
	if a := w.untried([]netip.Addr{listed}, t0.Add(time.Minute)); len(a) != 0 {
		t.Fatal("asked twice")
	}
	// Still in touch half an hour on: the block did not hold, so ask again.
	if a := w.untried([]netip.Addr{listed}, t0.Add(blockAgain)); len(a) != 1 {
		t.Fatal("not asked again")
	}
}

// Run tells Saw about the alarm test's account.
func TestRunSawDrill(t *testing.T) {
	env := t.TempDir()
	users := snapshot.Table{Rows: rows{{"uid": "1001", "username": "alex"}, {"uid": "1009", "username": "wh-test-0f0f0f"}}}
	var saw []string
	err := Run(context.Background(), Options{
		Env: env, Host: "pc", Once: true, Out: &bytes.Buffer{},
		Now: func() time.Time { return t0 },
		Collect: func(context.Context) (*snapshot.Snapshot, error) {
			return snap(map[string]snapshot.Table{"users": users}), nil
		},
		Rules: func() (charter.Rules, error) { return charter.Rules{}, nil },
		Drill: func() string { return "wh-test-0f0f0f" },
		Saw:   func(a string, at time.Time) { saw = append(saw, a) },
	})
	if err != nil || strings.Join(saw, ",") != "wh-test-0f0f0f" || len(Alerts(env, 10)) != 0 {
		t.Fatalf("saw %v, err %v, alerts %v", saw, err, Alerts(env, 10))
	}
}

// On Linux an account with id 0 that is not root is a new administrator,
// though it is in no administrators' group.
func TestNewRootByAnotherName(t *testing.T) {
	linux := func(users rows) *snapshot.Snapshot {
		s := snap(map[string]snapshot.Table{"users": {Rows: users}, "admins": {Rows: rows{{"username": "alex", "groupname": "sudo"}}}})
		s.Platform = "linux"
		return s
	}
	base := rows{{"uid": "0", "username": "root", "shell": "/bin/bash"}, {"uid": "1000", "username": "alex", "shell": "/bin/bash"}}
	w := &Watcher{}
	if r := w.Check(linux(base), t0); len(r.Signs) != 0 {
		t.Fatalf("baseline: %+v", r)
	}
	r := w.Check(linux(append(append(rows{}, base...), map[string]string{"uid": "0", "username": "toor", "shell": "/bin/sh"})), t0.Add(time.Minute))
	if keys(r) != "new-admin" || r.Signs[0].Detail != "toor" {
		t.Fatalf("a second root: %+v", r)
	}
	// A low id with a shell to sign in with is a new account.
	w = &Watcher{}
	w.Check(linux(base), t0)
	r = w.Check(linux(append(append(rows{}, base...), map[string]string{"uid": "998", "username": "svc", "shell": "/bin/bash"})), t0.Add(time.Minute))
	if keys(r) != "new-account" || r.Signs[0].Detail != "svc" {
		t.Fatalf("a low id with a shell: %+v", r)
	}
}
