package usage

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"whitehat/internal/snapshot"
)

func snap(platform string, listen, conns, admins []map[string]string) *snapshot.Snapshot {
	t := map[string]snapshot.Table{
		"listening_ports": {Rows: listen},
		"connections":     {Rows: conns},
	}
	if admins != nil {
		t["admins"] = snapshot.Table{Rows: admins}
	}
	return &snapshot.Snapshot{Host: "winbox", Platform: platform, Tables: t}
}

func lp(port, addr, proc string) map[string]string {
	return map[string]string{"port": port, "protocol": "6", "address": addr, "process": proc}
}

func conn(local, lport, remote string) map[string]string {
	return map[string]string{"protocol": "6", "local_address": local, "local_port": lport, "remote_address": remote, "remote_port": "50123"}
}

func TestTally(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	listen := []map[string]string{
		lp("445", "0.0.0.0", "System"),
		lp("3389", "::", "svchost.exe"),
		lp("8080", "127.0.0.1", "dev.exe"),                      // loopback only: not tallied
		lp("49664", "0.0.0.0", "lsass.exe"),                     // dynamic: not tallied
		{"port": "137", "protocol": "17", "address": "0.0.0.0"}, // UDP: not tallied
		lp("22", "192.0.2.10", "sshd"),
	}
	conns := []map[string]string{
		conn("192.0.2.10", "3389", "192.0.2.20"),     // another computer: used
		conn("192.0.2.10", "445", "192.0.2.10"),      // itself: not use
		conn("::ffff:192.0.2.10", "22", "127.0.0.1"), // loopback: not use
		conn("192.0.2.10", "51000", "198.51.100.7"),  // outgoing: not a listening port
	}
	l := New("winbox")
	if !l.Tally(snap("windows", listen, conns, []map[string]string{{"username": "alice"}}), t0) {
		t.Fatal("first check saw nothing new")
	}
	if len(l.Ports) != 3 {
		t.Fatalf("ports %+v", l.Ports)
	}
	if p, _ := l.Find(3389); !p.Used.Equal(t0) || p.From != "192.0.2.20" {
		t.Errorf("3389 %+v", p)
	}
	for _, port := range []int{22, 445} {
		if p, ok := l.Find(port); !ok || !p.Used.IsZero() {
			t.Errorf("%d %+v", port, p)
		}
	}
	if _, ok := l.Find(8080); ok {
		t.Error("loopback port tallied")
	}

	// The same ports a minute later: nothing new, one more check, same day.
	if l.Tally(snap("windows", listen, nil, []map[string]string{{"username": "alice"}}), t0.Add(time.Minute)) {
		t.Error("second check called new")
	}
	p, _ := l.Find(445)
	if p.Checks != 2 || p.Days != 1 || !p.First.Equal(t0) {
		t.Errorf("445 after two checks %+v", p)
	}
	// The next day counts as a second day.
	l.Tally(snap("windows", listen, nil, nil), t0.Add(24*time.Hour))
	if p, _ := l.Find(445); p.Days != 2 {
		t.Errorf("days %d", p.Days)
	}
	if got := l.AdminSince("ALICE"); !got.Equal(t0) {
		t.Errorf("admin since %v (a check without the admins table must not drop her)", got)
	}
	// She leaves the group and comes back: she starts again.
	t2 := t0.Add(48 * time.Hour)
	l.Tally(snap("windows", listen, nil, []map[string]string{}), t2)
	if !l.AdminSince("alice").IsZero() {
		t.Error("still an admin after leaving")
	}
	if !l.Tally(snap("windows", listen, nil, []map[string]string{{"username": "alice"}}), t2.Add(time.Minute)) {
		t.Error("coming back is not new")
	}
	if got := l.AdminSince("alice"); !got.Equal(t2.Add(time.Minute)) {
		t.Errorf("admin since %v", got)
	}
	// A port gone for longer than Forget leaves the record.
	l.Tally(snap("windows", []map[string]string{lp("445", "0.0.0.0", "System")}, nil, nil), t2.Add(Forget+time.Hour))
	if _, ok := l.Find(22); ok {
		t.Error("port 22 not forgotten")
	}
	if _, ok := l.Find(445); !ok {
		t.Error("port 445 forgotten")
	}
}

func TestDynamic(t *testing.T) {
	for _, c := range []struct {
		port     int
		platform string
		want     bool
	}{{32400, "windows", false}, {32768, "linux", true}, {32767, "linux", false}, {49152, "darwin", true}, {49151, "windows", false}} {
		if got := Dynamic(c.port, c.platform); got != c.want {
			t.Errorf("Dynamic(%d, %s) = %v", c.port, c.platform, got)
		}
	}
}

func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	if l, err := Load(dir); l != nil || err != nil {
		t.Fatalf("missing record: %v %v", l, err)
	}
	l := New("tux")
	l.Tally(snap("linux", []map[string]string{lp("22", "0.0.0.0", "sshd")}, nil, nil), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err := l.Save(dir); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil || got.Host != "tux" || len(got.Ports) != 1 || got.Ports[0].Port != 22 || got.File == "" {
		t.Fatalf("%+v %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(dir, Name), []byte(`{"host":"tux","ports":[{"port":70000}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("a port out of range was read")
	}
}
