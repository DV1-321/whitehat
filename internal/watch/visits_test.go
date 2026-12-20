package watch

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

var (
	scanner  = netip.MustParseAddr("203.0.113.9")
	scanner2 = netip.MustParseAddr("203.0.113.10")
	server   = netip.MustParseAddr("198.51.100.7")
	botnet   = netip.MustParseAddr("192.0.2.66")
	listedAs = func(a netip.Addr) (Listed, bool) {
		if a == botnet {
			return Listed{Words: "a list of botnet command servers", Botnet: true}, true
		}
		return Listed{Words: "a list of hijacked networks"}, a == scanner || a == scanner2 || a == server
	}
)

func web(port string) map[string]string {
	return map[string]string{"port": port, "protocol": "6", "address": "0.0.0.0", "process": "edgeproxy.exe"}
}

func conn(remote, lport, protocol, process string) map[string]string {
	return map[string]string{"protocol": protocol, "local_address": "192.168.1.20", "local_port": lport, "remote_address": remote, "remote_port": "50000", "process": process}
}

// A listed address that connected to a port this computer offers is a visit:
// no sign and nothing to block. One this computer reached itself is the
// tripwire as before, and so is one on a port that has just started listening.
func TestServiceVisits(t *testing.T) {
	w := &Watcher{Bad: listedAs}
	listen := snapshot.Table{Rows: rows{web("443"), {"port": "22", "protocol": "6", "address": "127.0.0.1", "process": "sshd.exe"}}}
	conns := snapshot.Table{Rows: rows{
		conn("203.0.113.9", "443", "6", "edgeproxy.exe"),
		conn("::ffff:203.0.113.10", "443", "6", "[System Process]"), // already closed, as Windows shows it
		conn("203.0.113.10", "443", "6", "edgeproxy.exe"),           // the same address and port once
		conn("198.51.100.7", "50123", "6", "updater.exe"),           // this computer reached it
		conn("203.0.113.9", "22", "6", "sshd.exe"),                  // a port that listens on this computer only
		conn("203.0.113.9", "443", "17", "edgeproxy.exe"),           // not TCP
		conn("192.0.2.66", "443", "6", "edgeproxy.exe"),             // a botnet's server, whichever way
	}}
	r := w.Check(snap(map[string]snapshot.Table{"listening_ports": listen, "connections": conns}), t0)
	if keys(r) != "bad-address" || fmt.Sprint(r.Bad) != fmt.Sprint([]netip.Addr{server, scanner, botnet}) {
		t.Fatalf("the contacts that are signs: %+v", r)
	}
	if d := r.Signs[0].Detail; strings.Contains(d, "203.0.113.10") || !strings.Contains(d, "updater.exe") || !strings.Contains(d, "sshd.exe") {
		t.Errorf("sign detail: %q", d)
	}
	want := []Visit{{Addr: scanner, Port: 443, Program: "edgeproxy.exe"}, {Addr: scanner2, Port: 443, Program: "edgeproxy.exe"}}
	if fmt.Sprint(r.Visits) != fmt.Sprint(want) {
		t.Errorf("visits: %v", r.Visits)
	}

	// Only visits: quiet.
	only := snapshot.Table{Rows: rows{conn("203.0.113.9", "443", "6", "edgeproxy.exe")}}
	if r = w.Check(snap(map[string]snapshot.Table{"listening_ports": listen, "connections": only}), t0.Add(time.Minute)); r.Level != 0 || len(r.Visits) != 1 || len(r.Bad) != 0 || len(r.Alarm) != 0 {
		t.Fatalf("a visit alone: %+v", r)
	}

	// A port that started listening while the watch runs is no service yet.
	newer := snapshot.Table{Rows: rows{web("443"), web("8080")}}
	at8080 := snapshot.Table{Rows: rows{conn("203.0.113.9", "8080", "6", "edgeproxy.exe")}}
	if r = w.Check(snap(map[string]snapshot.Table{"listening_ports": newer, "connections": at8080}), t0.Add(2*time.Minute)); keys(r) != "bad-address" || len(r.Visits) != 0 {
		t.Fatalf("a listed address on a port that just opened: %+v", r)
	}
	if r = w.Check(snap(map[string]snapshot.Table{"listening_ports": newer, "connections": at8080}), t0.Add(2*time.Minute+Window)); keys(r) != "bad-address" {
		t.Fatalf("at exactly the window it is still new: %+v", r)
	}
	if r = w.Check(snap(map[string]snapshot.Table{"listening_ports": newer, "connections": at8080}), t0.Add(3*time.Minute+Window)); keys(r) != "" || len(r.Visits) != 1 || r.Visits[0].Port != 8080 {
		t.Fatalf("after the window it is a service: %+v", r)
	}

	// Without the listening ports nothing is taken for a service.
	blind := &Watcher{Bad: listedAs}
	if r = blind.Check(snap(map[string]snapshot.Table{"listening_ports": {Error: "denied"}, "connections": only}), t0); keys(r) != "bad-address" || len(r.Visits) != 0 {
		t.Fatalf("listening ports unread: %+v", r)
	}
}

// The status keeps the addresses that reached each port for a day.
func TestAddReach(t *testing.T) {
	v := func(a netip.Addr, port int) Visit { return Visit{Addr: a, Port: port, Program: "edgeproxy.exe"} }
	got := addReach(nil, []Visit{v(scanner, 443), v(scanner2, 443), v(scanner, 80)}, t0)
	if len(got) != 2 || got[0].Port != 80 || got[1].Port != 443 || len(got[1].From) != 2 || !got[1].Since.Equal(t0) {
		t.Fatalf("first: %+v", got)
	}
	// The same address again: seen later, not twice; Since stays.
	got = addReach(got, []Visit{v(scanner, 443)}, t0.Add(time.Hour))
	if n, last := got[1].Count(t0.Add(time.Hour)); n != 2 || !last.Equal(t0.Add(time.Hour)) || !got[1].Since.Equal(t0) {
		t.Fatalf("again: %+v", got[1])
	}
	// A day on, what was not seen again is dropped, with the port it leaves empty.
	got = addReach(got, nil, t0.Add(24*time.Hour+time.Minute))
	if len(got) != 1 || got[0].Port != 443 || len(got[0].From) != 1 || got[0].From[0].Addr != scanner.String() {
		t.Fatalf("a day on: %+v", got)
	}
	// After a whole day without, the port starts again.
	got = addReach(addReach(got, nil, t0.Add(50*time.Hour)), []Visit{v(scanner2, 443)}, t0.Add(51*time.Hour))
	if len(got) != 1 || !got[0].Since.Equal(t0.Add(51*time.Hour)) {
		t.Fatalf("again after a day without: %+v", got)
	}
	// Kept small.
	var many []Visit
	for i := range 300 {
		many = append(many, v(netip.AddrFrom4([4]byte{203, 0, byte(i / 250), byte(i % 250)}), 1000+i%30))
	}
	got = addReach(nil, many, t0)
	if len(got) != reachPorts {
		t.Fatalf("ports kept: %d", len(got))
	}
	big := addReach(nil, many[:0:0], t0)
	for i := range 250 {
		big = addReach(big, []Visit{v(netip.AddrFrom4([4]byte{203, 0, 1, byte(i)}), 443)}, t0.Add(time.Duration(i)*time.Second))
	}
	if len(big[0].From) != reachKeep || big[0].From[0].Addr != "203.0.1.150" {
		t.Fatalf("addresses kept: %d, oldest %s", len(big[0].From), big[0].From[0].Addr)
	}
}

// In a run, a visit is not blocked, writes no alert, and is kept in the status,
// across a restart of the watch; -status says it.
func TestVisitsInRun(t *testing.T) {
	env := t.TempDir()
	listen := snapshot.Table{Rows: rows{web("443")}}
	conns := snapshot.Table{Rows: rows{conn("203.0.113.9", "443", "6", "[System Process]")}}
	var asked []netip.Addr
	run := func(at time.Time) {
		t.Helper()
		opt := Options{
			Env: env, Host: "pc", Once: false, Elevated: true, Out: &bytes.Buffer{}, Interval: time.Minute,
			Now: func() time.Time { return at },
			Collect: func(context.Context) (*snapshot.Snapshot, error) {
				return snap(map[string]snapshot.Table{"listening_ports": listen, "connections": conns}), nil
			},
			Rules:   func() (charter.Rules, error) { return charter.Rules{Containment: "auto"}, nil },
			Isolate: func(context.Context) error { t.Error("a visit cut the network"); return nil },
			Bad:     listedAs,
			Block:   func(_ context.Context, a netip.Addr) string { asked = append(asked, a); return "blocked" },
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // one check, then the run ends, as a standing watch would
		if err := Run(ctx, opt); err != nil {
			t.Fatal(err)
		}
	}
	run(t0)
	if len(asked) != 0 || len(Alerts(env, 10)) != 0 {
		t.Fatalf("blocked %v, alerts %+v", asked, Alerts(env, 10))
	}
	st, _ := LoadStatus(env)
	if len(st.Reached) != 1 || st.Reached[0].Port != 443 || st.Reached[0].Program != "edgeproxy.exe" {
		t.Fatalf("status: %+v", st.Reached)
	}
	conns = snapshot.Table{Rows: rows{conn("203.0.113.10", "443", "6", "edgeproxy.exe")}}
	run(t0.Add(time.Hour))
	if st, _ = LoadStatus(env); len(st.Reached) != 1 || len(st.Reached[0].From) != 2 || !st.Reached[0].Since.Equal(t0) {
		t.Fatalf("after a restart: %+v", st.Reached)
	}
	var out bytes.Buffer
	PrintStatus(&out, env, t0.Add(time.Hour))
	if s := out.String(); !strings.Contains(s, "reached from the internet: port 443 (edgeproxy.exe), by 2 addresses") || !strings.Contains(s, "nothing was blocked for it") {
		t.Errorf("status:\n%s", s)
	}
}
