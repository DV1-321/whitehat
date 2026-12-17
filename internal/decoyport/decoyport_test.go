package decoyport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- helpers ----

type running struct {
	s      *Server
	at     map[uint16]string // port it stands for -> where it really listens
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	err    error
}

// start runs s on 127.0.0.1, on ports the system picks.
func start(t *testing.T, s *Server) *running {
	t.Helper()
	if s.Env == "" {
		s.Env = t.TempDir()
	}
	if s.Allowed == nil {
		s.Allowed = func() bool { return true }
	}
	if len(s.Ports) == 0 {
		s.Ports = []uint16{2222}
	}
	s.loopback = true
	got := make(chan []bound, 1)
	s.onBound = func(b []bound) { got <- b }
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{s: s, at: map[uint16]string{}, cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- s.Run(ctx) }()
	select {
	case b := <-got:
		for _, x := range b {
			ap, err := netip.ParseAddrPort(x.At)
			if err != nil || !ap.Addr().IsLoopback() {
				t.Fatalf("a test listener is at %q, not on loopback", x.At)
			}
			r.at[x.Port] = x.At
		}
	case err := <-r.done:
		cancel()
		t.Fatalf("Run ended at once: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("Run did not start listening")
	}
	t.Cleanup(func() { r.stop(t) })
	return r
}

func (r *running) stop(t *testing.T) error {
	t.Helper()
	r.once.Do(func() {
		r.cancel()
		select {
		case r.err = <-r.done:
		case <-time.After(15 * time.Second):
			t.Error("Run did not return after its context was done")
		}
	})
	return r.err
}

func (r *running) dial(t *testing.T, port uint16) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", r.at[port], 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// closedBy reads until the other side ends the connection and returns what
// it sent and how long that took. A timeout fails the test.
func closedBy(t *testing.T, c net.Conn, within time.Duration) ([]byte, time.Duration) {
	t.Helper()
	t0 := time.Now()
	c.SetReadDeadline(t0.Add(within))
	b, err := io.ReadAll(c)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("the connection was still open after %v", within)
	}
	return b, time.Since(t0)
}

func readLog(t *testing.T, env string) []Trip {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(env, LogName))
	if err != nil {
		t.Fatal(err)
	}
	var out []Trip
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte{'\n'}) {
		var tr Trip
		if err := json.Unmarshal(l, &tr); err != nil {
			t.Fatalf("log line is not JSON: %v", err)
		}
		out = append(out, tr)
	}
	return out
}

func sumHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// tripOf makes the trip the server would write for data from src.
func tripOf(src string, port int, data []byte, at time.Time) Trip {
	n, sum, head := sample(bytes.NewReader(data))
	return Trip{At: at, Source: src, Port: port, Bytes: n, SHA256: sum, Sample: head}
}

// unit makes a server whose record can be called without any listener.
func unit(t *testing.T, now *time.Time) *Server {
	s := &Server{Env: t.TempDir(), Now: func() time.Time { return *now }}
	s.reset()
	return s
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// ---- addresses and ports ----

func TestPick(t *testing.T) {
	ifaces := []Iface{
		{Name: "lo", Addrs: []netip.Addr{addr("127.0.0.1"), addr("::1")}},
		{Name: "Ethernet", Addrs: []netip.Addr{addr("192.168.1.20"), addr("fe80::1"), addr("2001:db8::5"), addr("192.168.1.20")}},
		{Name: "wan", Addrs: []netip.Addr{addr("203.0.113.9"), addr("8.8.8.8")}},
		{Name: "vEthernet", Addrs: []netip.Addr{addr("172.16.5.1"), addr("172.32.0.1"), addr("172.15.255.255")}},
		{Name: "office", Addrs: []netip.Addr{addr("10.1.2.3"), addr("::ffff:10.9.9.9"), addr("11.0.0.1")}},
		{Name: "Tailscale", Addrs: []netip.Addr{addr("100.101.102.103")}},
		{Name: "tun0", Addrs: []netip.Addr{addr("100.64.0.7"), addr("fd7a:115c:a1e0::7")}},
		{Name: "cgnat", Addrs: []netip.Addr{addr("100.70.0.1")}}, // a provider's address, not Tailscale
		{Name: "odd", Addrs: []netip.Addr{addr("0.0.0.0"), addr("169.254.3.4"), addr("192.169.0.1"), addr("100.128.0.1"), {}}},
	}
	got, err := Pick(ifaces)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.1.2.3", "10.9.9.9", "100.64.0.7", "100.101.102.103", "172.16.5.1", "192.168.1.20"}
	var have []string
	for _, a := range got {
		have = append(have, a.String())
	}
	if strings.Join(have, " ") != strings.Join(want, " ") {
		t.Errorf("Pick = %v, want %v", have, want)
	}

	for _, only := range [][]Iface{
		nil,
		{{Name: "lo", Addrs: []netip.Addr{addr("127.0.0.1")}}},
		{{Name: "wan", Addrs: []netip.Addr{addr("203.0.113.9"), addr("0.0.0.0"), addr("2001:db8::1")}}},
		{{Name: "cgnat", Addrs: []netip.Addr{addr("100.70.0.1")}}},
	} {
		if got, err := Pick(only); err == nil {
			t.Errorf("Pick(%v) = %v, want an error", only, got)
		}
	}

	for a, want := range map[string]bool{
		"10.0.0.1": true, "172.31.255.255": true, "192.168.0.1": true, "100.64.0.1": true, "100.127.255.255": true,
		"0.0.0.0": false, "127.0.0.1": false, "127.5.5.5": false, "1.1.1.1": false, "172.32.0.1": false,
		"169.254.1.1": false, "224.0.0.1": false, "255.255.255.255": false, "::": false, "::1": false,
		"fd7a:115c:a1e0::1": false, "fd00::1": false, "::ffff:10.0.0.1": false,
	} {
		if bindable(addr(a)) != want {
			t.Errorf("bindable(%s) = %v, want %v", a, !want, want)
		}
	}
}

// TestNoWiderThanPick holds that only the test field puts a listener on
// loopback, and that more addresses than MaxAddrs are cut and counted.
func TestNoWiderThanPick(t *testing.T) {
	s := &Server{ifaces: func() ([]Iface, error) {
		return []Iface{{Name: "lo", Addrs: []netip.Addr{addr("127.0.0.1")}}, {Name: "wan", Addrs: []netip.Addr{addr("198.51.100.4")}}}, nil
	}}
	if got, _, err := s.addrs(); err == nil {
		t.Errorf("addrs = %v with only loopback and a public address, want an error", got)
	}
	var many []netip.Addr
	for i := 1; i <= MaxAddrs+3; i++ {
		many = append(many, netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}))
	}
	s.ifaces = func() ([]Iface, error) { return []Iface{{Name: "eth", Addrs: many}}, nil }
	got, skipped, err := s.addrs()
	if err != nil || len(got) != MaxAddrs || skipped != 3 {
		t.Errorf("addrs = %d addresses, %d skipped, %v; want %d, 3, nil", len(got), skipped, err, MaxAddrs)
	}
	if s.gone(got) {
		t.Error("gone = true while every address is still there")
	}
	s.ifaces = func() ([]Iface, error) { return []Iface{{Name: "eth", Addrs: many[1:]}}, nil }
	if !s.gone(got) {
		t.Error("gone = false after an address left")
	}
	s.ifaces = func() ([]Iface, error) { return nil, errors.New("cannot read") }
	if s.gone(got) {
		t.Error("gone = true when the addresses could not be read")
	}
}

func TestPorts(t *testing.T) {
	want := []uint16{21, 23, 2222, 2323, 3306, 5900, 8081}
	got := Ports()
	if len(got) != len(want) {
		t.Fatalf("Ports = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Ports = %v, want %v", got, want)
		}
	}
	got[0] = 80 // a caller's copy; the list itself must not move
	if Ports()[0] != 21 {
		t.Error("Ports hands out the list itself")
	}
	for p := range banners {
		if !listed(int(p)) {
			t.Errorf("a banner for port %d, which is not in the list", p)
		}
	}
	ok := [][]uint16{{21}, {2222, 23}, {21, 23, 8081}}
	bad := [][]uint16{nil, {}, {22}, {80}, {443}, {0}, {3389}, {2222, 2222}, {21, 23, 2222, 2323}, {21, 445}}
	for _, p := range ok {
		if err := CheckPorts(p); err != nil {
			t.Errorf("CheckPorts(%v) = %v", p, err)
		}
	}
	for _, p := range bad {
		if err := CheckPorts(p); err == nil {
			t.Errorf("CheckPorts(%v) = nil", p)
		}
	}
	env := t.TempDir()
	yes := func() bool { return true }
	for _, s := range []*Server{
		{Env: env, Allowed: yes, Ports: []uint16{22}},
		{Env: env, Allowed: yes, Ports: []uint16{21, 23, 2222, 2323}},
		{Env: env, Allowed: yes},
		{Allowed: yes, Ports: []uint16{21}},
		{Env: env, Allowed: yes, Ports: []uint16{21}, Tarpit: MaxTarpit + 1},
		{Env: env, Allowed: yes, Ports: []uint16{21}, Deadline: MaxDeadline + 1},
		{Env: env, Allowed: yes, Ports: []uint16{21}, Deadline: -1},
	} {
		s.loopback = true
		if err := s.Run(context.Background()); err == nil || err == ErrNotAllowed {
			t.Errorf("Run with %+v, %v, %v = %v, want a refusal", s.Ports, s.Tarpit, s.Deadline, err)
		}
	}
}

func TestLimitsAreWhatTheDocsSay(t *testing.T) {
	for name, pair := range map[string][2]int64{
		"MaxPorts": {MaxPorts, 3}, "MaxConns": {MaxConns, 32}, "MaxPerSource": {MaxPerSource, 4},
		"MaxTripsHour": {MaxTripsHour, 60}, "MaxTripsSource": {MaxTripsSource, 6},
		"MaxRead": {MaxRead, 512}, "SampleBytes": {SampleBytes, 64}, "MaxLogBytes": {MaxLogBytes, 4 << 20},
		"DefaultDeadline": {int64(DefaultDeadline), int64(20 * time.Second)},
		"MaxTarpit":       {int64(MaxTarpit), int64(120 * time.Second)},
		"AlarmEvery":      {int64(AlarmEvery), int64(10 * time.Minute)},
		"MaxLine":         {MaxLine, 4 << 10}, "beatEvery": {int64(beatEvery), int64(time.Minute)},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s = %d, want %d", name, pair[0], pair[1])
		}
	}
	if alarmQueue < 1 || alarmQueue > 64 || MaxAddrs*MaxPorts > 64 {
		t.Error("the queue or the number of listeners is not small")
	}
}

func TestPortInUse(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	at := netip.MustParseAddrPort(ln.Addr().String())
	got, err := bind(context.Background(), at)
	if err == nil {
		got.Close()
		t.Fatal("bind on a port in use gave a listener")
	}
	if !strings.Contains(err.Error(), "port "+strconv.Itoa(int(at.Port()))+" on 127.0.0.1") || !strings.Contains(err.Error(), "in use") {
		t.Errorf("the error does not name the port: %v", err)
	}
}

// ---- one connection ----

func TestPeerThatSendsMegabytes(t *testing.T) {
	r := start(t, &Server{Deadline: 10 * time.Second})
	c := r.dial(t, 2222)
	big := bytes.Repeat([]byte("0123456789abcdef"), 2<<20/16)
	go c.Write(big) // fails when the other side closes; that is the point
	got, took := closedBy(t, c, 5*time.Second)
	if len(got) != 0 {
		t.Errorf("the decoy sent %d bytes", len(got))
	}
	if took > 3*time.Second {
		t.Errorf("closed after %v; a full read should end it at once", took)
	}
	until(t, "the trip", func() bool { return r.s.Status().Trips == 1 })
	tr := readLog(t, r.s.Env)[0]
	if tr.Bytes != MaxRead || tr.SHA256 != sumHex(big[:MaxRead]) || tr.Sample != hex.EncodeToString(big[:SampleBytes]) {
		t.Errorf("trip = %+v", tr)
	}
	if tr.Source != "127.0.0.1" || tr.Port != 2222 || tr.At.IsZero() || tr.At.Location() != time.UTC {
		t.Errorf("trip = %+v", tr)
	}
	if fi, _ := os.Stat(filepath.Join(r.s.Env, LogName)); fi.Size() > 512 {
		t.Errorf("megabytes in made a log of %d bytes", fi.Size())
	}
}

func TestPeerThatSendsNothing(t *testing.T) {
	r := start(t, &Server{Deadline: 300 * time.Millisecond})
	c := r.dial(t, 2222)
	got, took := closedBy(t, c, 5*time.Second)
	if len(got) != 0 {
		t.Errorf("the decoy sent %d bytes", len(got))
	}
	if took < 200*time.Millisecond || took > 3*time.Second {
		t.Errorf("closed after %v, want about 300ms", took)
	}
	until(t, "the trip", func() bool { return r.s.Status().Trips == 1 })
	tr := readLog(t, r.s.Env)[0]
	if tr.Bytes != 0 || tr.Sample != "" || tr.SHA256 != sumHex(nil) {
		t.Errorf("trip = %+v", tr)
	}
}

// A peer that sends a byte now and then cannot hold the connection past the
// deadline: the deadline is one time for the whole connection, not per read.
// (One byte every 100 ms against 500 ms stands for one a second against 20 s.)
func TestPeerThatDrips(t *testing.T) {
	r := start(t, &Server{Deadline: 500 * time.Millisecond})
	c := r.dial(t, 2222)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			if _, err := c.Write([]byte{'A'}); err != nil {
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
	_, took := closedBy(t, c, 5*time.Second)
	if took < 300*time.Millisecond || took > 3*time.Second {
		t.Errorf("closed after %v, want about 500ms", took)
	}
	until(t, "the trip", func() bool { return r.s.Status().Trips == 1 })
	tr := readLog(t, r.s.Env)[0]
	if tr.Bytes < 1 || tr.Bytes > 12 || tr.Sample != strings.Repeat("41", tr.Bytes) {
		t.Errorf("trip = %+v", tr)
	}
}

func TestSampleReadsNoMoreThanItMay(t *testing.T) {
	src := &counting{r: bytes.NewReader(make([]byte, 1<<20))}
	if n, _, head := sample(src); n != MaxRead || src.n != MaxRead || len(head) != 2*SampleBytes {
		t.Errorf("sample read %d (asked for %d), head %d", n, src.n, len(head))
	}
	// A reader that never gives a byte and never fails cannot hold it.
	if n, sum, head := sample(stuck{}); n != 0 || head != "" || sum != sumHex(nil) {
		t.Errorf("sample of nothing = %d %q %q", n, sum, head)
	}
}

type counting struct {
	r io.Reader
	n int
}

func (c *counting) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

type stuck struct{}

func (stuck) Read([]byte) (int, error) { return 0, nil }

func TestTarpitAndBanner(t *testing.T) {
	r := start(t, &Server{Ports: []uint16{21, 23}, Deadline: 100 * time.Millisecond, Tarpit: 500 * time.Millisecond, Banner: true})
	c := r.dial(t, 23) // no banner for this port
	c.Write([]byte("x"))
	got, took := closedBy(t, c, 5*time.Second)
	if len(got) != 0 {
		t.Errorf("the tarpit sent %q", got)
	}
	if took < 400*time.Millisecond || took > 3*time.Second {
		t.Errorf("held for %v, want about 500ms", took)
	}
	// The trip is written when the reading ends, not when the hold does.
	c = r.dial(t, 21)
	c.Write([]byte("USER %s\x00\r\nreflect-me"))
	until(t, "the second trip, written while the connection is held", func() bool { return r.s.Status().Trips == 2 })
	got, _ = closedBy(t, c, 5*time.Second)
	if string(got) != banners[21] {
		t.Errorf("port 21 sent %q, want the fixed line and nothing else", got)
	}
}

// ---- limits ----

func TestPerSourceLimit(t *testing.T) {
	r := start(t, &Server{Deadline: 10 * time.Second})
	var held []net.Conn
	for i := 0; i < MaxPerSource; i++ {
		held = append(held, r.dial(t, 2222))
	}
	until(t, "the held connections", func() bool { return r.s.Status().Connections == MaxPerSource })
	// The one over the limit is closed at once. On Linux the reset can reach
	// the caller before its dial returns, which is the same refusal.
	extra, err := net.DialTimeout("tcp4", r.at[2222], 3*time.Second)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("dial: %v", err)
	}
	if err == nil {
		t.Cleanup(func() { extra.Close() })
		if _, took := closedBy(t, extra, 3*time.Second); took > 2*time.Second {
			t.Errorf("the one over the limit was closed after %v, want at once", took)
		}
	}
	until(t, "the refusal to be counted", func() bool { return r.s.Status().Refused == 1 })
	if st := r.s.Status(); st.Trips != 0 || st.Connections != MaxPerSource+1 {
		t.Errorf("status = %+v", st)
	}
	for _, c := range held {
		c.Close()
	}
	until(t, "the places to come free", func() bool { return r.s.Status().Trips == MaxPerSource })
	again := r.dial(t, 2222)
	again.Write([]byte("hi"))
	again.Close()
	until(t, "a connection after the places came free", func() bool { return r.s.Status().Trips == MaxPerSource+1 })
	if st := r.s.Status(); st.Refused != 1 {
		t.Errorf("status = %+v", st)
	}
}

func TestConnLimit(t *testing.T) {
	r := start(t, &Server{Deadline: 10 * time.Second})
	from := func(host int) (net.Conn, error) {
		d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(host))}}
		return d.Dial("tcp4", r.at[2222])
	}
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for host := 2; len(held) < MaxConns; host++ {
		for i := 0; i < MaxPerSource && len(held) < MaxConns; i++ {
			c, err := from(host)
			if err != nil {
				t.Skipf("this system does not let a test connect from 127.0.0.%d: %v", host, err)
			}
			held = append(held, c)
		}
	}
	until(t, "every place to be taken", func() bool {
		r.s.mu.Lock()
		defer r.s.mu.Unlock()
		return r.s.active == MaxConns
	})
	extra, err := from(200) // an address with nothing held, so only the total stops it
	if err != nil {
		t.Skip(err)
	}
	held = append(held, extra)
	if _, took := closedBy(t, extra, 3*time.Second); took > 2*time.Second {
		t.Errorf("connection %d was closed after %v, want at once", MaxConns+1, took)
	}
	until(t, "the refusal to be counted", func() bool { return r.s.Status().Refused == 1 })
	r.s.mu.Lock()
	active, sources := r.s.active, len(r.s.perSrc)
	r.s.mu.Unlock()
	if active != MaxConns || sources != MaxConns/MaxPerSource {
		t.Errorf("%d held from %d addresses, want %d from %d", active, sources, MaxConns, MaxConns/MaxPerSource)
	}
}

func TestHourlyCaps(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	s := unit(t, &now)
	hit := func(src string) {
		s.record(addr(src), tripOf(src, 23, []byte("x"), now))
		now = now.Add(time.Second)
	}
	for i := 0; i < MaxTripsSource+3; i++ {
		hit("10.0.0.1")
	}
	if st := s.Status(); st.Trips != MaxTripsSource || st.Unlogged != 3 {
		t.Fatalf("one address: %d written, %d over; want %d and 3", st.Trips, st.Unlogged, MaxTripsSource)
	}
	for h := 2; s.Status().Trips < MaxTripsHour; h++ {
		for i := 0; i < MaxTripsSource; i++ {
			hit("10.0.0." + strconv.Itoa(h))
		}
	}
	for h := 100; h < 110; h++ {
		hit("10.0.1." + strconv.Itoa(h)) // new addresses, but the hour is full
	}
	st := s.Status()
	if st.Trips != MaxTripsHour || st.Unlogged != 13 {
		t.Fatalf("%d written, %d over; want %d and 13", st.Trips, st.Unlogged, MaxTripsHour)
	}
	if n := len(readLog(t, s.Env)); n != MaxTripsHour {
		t.Fatalf("the log has %d lines, want %d", n, MaxTripsHour)
	}
	if len(s.written) > MaxTripsHour {
		t.Errorf("%d trips remembered, want %d at most", len(s.written), MaxTripsHour)
	}
	now = now.Add(time.Hour)
	hit("10.0.0.1")
	if st := s.Status(); st.Trips != MaxTripsHour+1 || len(s.written) != 1 {
		t.Errorf("an hour on: %d written, %d remembered", st.Trips, len(s.written))
	}
	// A clock that jumps back must not leave the hour full for ever.
	now = now.Add(-48 * time.Hour)
	hit("10.0.0.1")
	if st := s.Status(); st.Trips != MaxTripsHour+2 {
		t.Errorf("after the clock went back: %d written", st.Trips)
	}
}

func TestLogSizeCap(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	s := unit(t, &now)
	p := filepath.Join(s.Env, LogName)
	old := bytes.Repeat([]byte("old line\n"), MaxLogBytes/9)
	if err := os.WriteFile(p, old, 0o640); err != nil {
		t.Fatal(err)
	}
	s.record(addr("10.0.0.1"), tripOf("10.0.0.1", 23, []byte("x"), now))
	st := s.Status()
	if st.LogRotations != 1 || st.Trips != 1 || st.LogStopped {
		t.Fatalf("status = %+v", st)
	}
	if fi, err := os.Stat(p + ".1"); err != nil || fi.Size() != int64(len(old)) {
		t.Fatalf("the full log was not put aside whole: %v", err)
	}
	if fi, _ := os.Stat(p); fi.Size() > 512 || len(readLog(t, s.Env)) != 1 {
		t.Fatalf("the new log is %d bytes", fi.Size())
	}

	// When the full log cannot be put aside, writing stops and the status says so.
	s = unit(t, &now)
	s.OnTrip = func(Trip) {}
	s.reset()
	p = filepath.Join(s.Env, LogName)
	if err := os.WriteFile(p, old, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p+".1", "in the way"), 0o750); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		s.record(addr("10.0.0.1"), tripOf("10.0.0.1", 23, []byte("x"), now))
	}
	st = s.Status()
	if !st.LogStopped || st.Trips != 0 || st.WriteErrors != 3 {
		t.Fatalf("status = %+v", st)
	}
	if fi, _ := os.Stat(p); fi.Size() != int64(len(old)) {
		t.Errorf("the full log grew to %d bytes", fi.Size())
	}
	if len(s.queue) != 1 {
		t.Errorf("%d trips wait for OnTrip, want 1: a full log must not silence the alarm", len(s.queue))
	}
	if err := saveStatus(s.Env, st); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(s.Env, StatusName))
	if !bytes.Contains(b, []byte(`"log_stopped": true`)) {
		t.Errorf("the status file does not say the log stopped:\n%s", b)
	}
}

// ---- what is kept of the peer's bytes ----

func TestOnlyHexIsKept(t *testing.T) {
	var told []Trip
	var mu sync.Mutex
	r := start(t, &Server{Version: "0.3.24", OnTrip: func(tr Trip) {
		mu.Lock()
		told = append(told, tr)
		mu.Unlock()
	}})
	evil := []byte("EVIL\x1b[31m\x00\r\n\u202egnp.exe\u2066\"}\n{\"source\":\"8.8.8.8\"}\x7f\xff\xfe<script>")
	if len(evil) > SampleBytes {
		t.Fatalf("the test input is %d bytes; keep it within the sample", len(evil))
	}
	c := r.dial(t, 2222)
	c.Write(evil)
	c.Close()
	until(t, "the trip", func() bool { return r.s.Status().Trips == 1 })
	until(t, "OnTrip", func() bool { mu.Lock(); defer mu.Unlock(); return len(told) == 1 })
	if err := r.stop(t); err != nil {
		t.Fatalf("Run = %v", err)
	}
	for _, name := range []string{LogName, StatusName} {
		b, err := os.ReadFile(filepath.Join(r.s.Env, name))
		if err != nil {
			t.Fatal(err)
		}
		for i, ch := range b {
			if ch != '\n' && (ch < 0x20 || ch > 0x7e) {
				t.Fatalf("%s: byte %#x at %d; only plain ASCII may be written", name, ch, i)
			}
		}
		for _, part := range []string{"EVIL", "gnp.exe", "script", "8.8.8.8", "\x1b", "\u202e"} {
			if bytes.Contains(b, []byte(part)) {
				t.Errorf("%s holds %q from the peer as text", name, part)
			}
		}
	}
	if n := bytes.Count(mustRead(t, filepath.Join(r.s.Env, LogName)), []byte{'\n'}); n != 1 {
		t.Errorf("the peer's bytes made %d log lines, want 1", n)
	}
	tr := readLog(t, r.s.Env)[0]
	raw, err := hex.DecodeString(tr.Sample)
	if err != nil || !bytes.Equal(raw, evil) || tr.Bytes != len(evil) || tr.SHA256 != sumHex(evil) {
		t.Errorf("trip = %+v", tr)
	}
	if tr.Source != "127.0.0.1" {
		t.Errorf("source = %q, want the address the connection came from", tr.Source)
	}
	mu.Lock()
	defer mu.Unlock()
	if told[0] != tr {
		t.Errorf("OnTrip got %+v, the log has %+v", told[0], tr)
	}
	got, dropped, err := ReadTrips(r.s.Env, 10)
	if err != nil || dropped != 0 || len(got) != 1 || got[0] != tr {
		t.Errorf("ReadTrips = %+v, %d, %v", got, dropped, err)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ---- OnTrip ----

func TestOnTripOncePerSourcePerTenMinutes(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	s := unit(t, &now)
	s.OnTrip = func(Trip) {}
	s.reset() // makes the queue; nothing takes from it here
	hit := func(src string) { s.record(addr(src), tripOf(src, 23, nil, now)) }
	hit("10.0.0.1")
	hit("10.0.0.1")
	now = now.Add(AlarmEvery - time.Second)
	hit("10.0.0.1")
	if len(s.queue) != 1 {
		t.Fatalf("%d alarms for one address inside ten minutes, want 1", len(s.queue))
	}
	hit("10.0.0.2")
	if len(s.queue) != 2 {
		t.Fatalf("another address did not get its own alarm")
	}
	now = now.Add(2 * time.Second)
	hit("10.0.0.1")
	if len(s.queue) != 3 {
		t.Fatalf("no alarm after ten minutes had passed")
	}
	if len(s.alarmed) > 2 {
		t.Errorf("%d addresses remembered", len(s.alarmed))
	}
}

func TestOnTripQueueIsBoundedAndDrops(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	s := unit(t, &now)
	s.OnTrip = func(Trip) {}
	s.reset()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < alarmQueue+5; i++ {
			src := "10.0.0." + strconv.Itoa(i+1)
			s.record(addr(src), tripOf(src, 23, nil, now))
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("record waited for a full queue")
	}
	st := s.Status()
	if len(s.queue) != alarmQueue || st.AlarmsDropped != 5 || st.Trips != alarmQueue+5 {
		t.Errorf("%d wait, %d dropped, %d written", len(s.queue), st.AlarmsDropped, st.Trips)
	}
}

func TestOnTripCannotHoldUpListening(t *testing.T) {
	entered, release := make(chan Trip, 8), make(chan struct{})
	var calls atomic.Int32
	r := start(t, &Server{OnTrip: func(tr Trip) {
		calls.Add(1)
		entered <- tr
		<-release
	}})
	hit := func() {
		c := r.dial(t, 2222)
		c.Write([]byte("a"))
		c.Close()
	}
	hit()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("OnTrip was not called")
	}
	// OnTrip now blocks. Connections are still taken and written.
	for i := 0; i < 3; i++ {
		hit()
	}
	until(t, "trips written while OnTrip blocks", func() bool { return r.s.Status().Trips == 4 })
	close(release)
	if err := r.stop(t); err != nil {
		t.Fatalf("Run = %v", err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("OnTrip was called %d times for one address in ten minutes, want 1", n)
	}
}

// ---- Allowed ----

func TestAllowedTurningFalse(t *testing.T) {
	var ok atomic.Bool
	ok.Store(true)
	s := &Server{Allowed: ok.Load, tick: 20 * time.Millisecond, cache: 5 * time.Millisecond, Deadline: 10 * time.Second}
	r := start(t, s)
	held := r.dial(t, 2222) // a connection in progress must end too
	until(t, "the held connection", func() bool { return r.s.Status().Connections == 1 })
	ok.Store(false)
	select {
	case err := <-r.done:
		r.done <- err
		if err != ErrNotAllowed {
			t.Fatalf("Run = %v, want ErrNotAllowed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run went on after Allowed said no")
	}
	if _, took := closedBy(t, held, 3*time.Second); took > 2*time.Second {
		t.Errorf("the held connection ended after %v", took)
	}
	if c, err := net.DialTimeout("tcp4", r.at[2222], time.Second); err == nil {
		c.Close()
		t.Error("the port still takes connections")
	}
	b := mustRead(t, filepath.Join(s.Env, StatusName))
	if !bytes.Contains(b, []byte(`"stopped": true`)) {
		t.Errorf("the last status does not say it stopped:\n%s", b)
	}
}

func TestNotAllowedNeverListens(t *testing.T) {
	for _, allowed := range []func() bool{nil, func() bool { return false }} {
		s := &Server{Env: t.TempDir(), Ports: []uint16{2222}, Allowed: allowed, loopback: true}
		s.onBound = func([]bound) { t.Error("a port was opened") }
		if err := s.Run(context.Background()); err != ErrNotAllowed {
			t.Errorf("Run = %v, want ErrNotAllowed", err)
		}
		if _, err := os.Stat(filepath.Join(s.Env, StatusName)); err == nil {
			t.Error("a status was written")
		}
	}
}

func TestAllowedIsNotAskedPerConnection(t *testing.T) {
	var asked atomic.Int32
	s := &Server{Allowed: func() bool { asked.Add(1); return true }}
	r := start(t, s)
	for i := 0; i < 40; i++ {
		// Forty at once pass the limit for one source. On Linux a refusal can
		// reach the caller as a reset before its dial returns; the server
		// has counted that connection all the same.
		c, err := net.DialTimeout("tcp4", r.at[2222], 3*time.Second)
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("dial: %v", err)
		}
		if err == nil {
			c.Close()
		}
	}
	until(t, "the connections", func() bool { return r.s.Status().Connections == 40 })
	if n := asked.Load(); n > 8 {
		t.Errorf("Allowed was asked %d times for 40 quick connections; it reads a file each time", n)
	}
}

// ---- shutdown ----

func TestRunEndsCleanly(t *testing.T) {
	settle := func() int {
		n := runtime.NumGoroutine()
		for i := 0; i < 200; i++ {
			time.Sleep(10 * time.Millisecond)
			if m := runtime.NumGoroutine(); m == n && i > 5 {
				break
			} else {
				n = m
			}
		}
		return n
	}
	before := settle()
	s := &Server{Ports: []uint16{21, 2222, 5900}, Deadline: 30 * time.Second, Tarpit: 60 * time.Second, OnTrip: func(Trip) {}, beatEvery: 20 * time.Millisecond}
	r := start(t, s)
	if len(r.at) != 3 {
		t.Fatalf("%d listeners, want 3", len(r.at))
	}
	var cs []net.Conn
	for _, p := range s.Ports {
		c := r.dial(t, p)
		cs = append(cs, c)
		if p != 21 {
			c.Write([]byte("held in the tarpit")) // port 21 is still being read
		}
	}
	until(t, "three connections", func() bool { return r.s.Status().Connections == 3 })
	t0 := time.Now()
	if err := r.stop(t); err != nil {
		t.Fatalf("Run = %v, want nil when its context is done", err)
	}
	if d := time.Since(t0); d > 3*time.Second {
		t.Errorf("Run took %v to end with connections held", d)
	}
	for _, c := range cs {
		closedBy(t, c, 3*time.Second)
		c.Close()
	}
	for _, at := range r.at {
		if c, err := net.DialTimeout("tcp4", at, 500*time.Millisecond); err == nil {
			c.Close()
			t.Errorf("%s still takes connections", at)
		}
	}
	s.mu.Lock()
	active, sources, conns := s.active, len(s.perSrc), len(s.conns)
	s.mu.Unlock()
	if active != 0 || sources != 0 || conns != 0 {
		t.Errorf("after Run: %d held, %d addresses, %d connections", active, sources, conns)
	}
	var after int
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if after = runtime.NumGoroutine(); after <= before {
			break
		}
	}
	if after > before {
		buf := make([]byte, 1<<16)
		t.Errorf("%d goroutines before, %d after:\n%s", before, after, buf[:runtime.Stack(buf, true)])
	}
	// It can be run again, and not twice at once.
	r2 := start(t, s)
	if err := s.Run(context.Background()); err == nil {
		t.Error("a second Run at the same time was not refused")
	}
	r2.stop(t)
}

func TestHeartbeat(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	s := &Server{Version: "0.3.24\x1b[2J bad", Now: clock, beatEvery: 20 * time.Millisecond}
	r := start(t, s)
	mu.Lock()
	now = now.Add(5 * time.Minute)
	mu.Unlock()
	var st Status
	until(t, "a later heartbeat", func() bool {
		b, err := os.ReadFile(filepath.Join(s.Env, StatusName))
		return err == nil && json.Unmarshal(b, &st) == nil && st.At.Sub(st.Since) == 5*time.Minute
	})
	if st.Version != "" {
		t.Errorf("a version that is not a version was written: %q", st.Version)
	}
	if len(st.Ports) != 1 || st.Ports[0] != 2222 || len(st.Addresses) != 1 || st.PID != os.Getpid() || st.Stopped {
		t.Errorf("status = %+v", st)
	}
	r.stop(t)
}

// ---- the readers ----

func TestReadTripsRefusesGarbage(t *testing.T) {
	env := t.TempDir()
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	line := func(tr Trip) string {
		b, _ := json.Marshal(tr)
		return string(b)
	}
	good1 := tripOf("192.168.1.50", 23, []byte("hello"), at)
	good2 := tripOf("203.0.113.7", 2222, bytes.Repeat([]byte{0xff}, 600), at.Add(time.Minute))
	good3 := tripOf("10.0.0.9", 21, nil, at.Add(2*time.Minute))
	mod := func(f func(*Trip)) string {
		tr := good1
		f(&tr)
		return line(tr)
	}
	bad := []string{
		"",
		"not json",
		"{}",
		"[]",
		"null",
		`{"at":"2026-12-04T10:00:00Z"}`,
		line(good1) + " " + line(good1),
		line(good1) + "x",
		strings.Replace(line(good1), "}", `,"note":"hi"}`, 1),
		strings.Replace(line(good1), `"port":23`, `"port":"23"`, 1),
		`{"at":"2026-12-04T10:00:00Z","source":"192.168.1.50","port":23,"bytes":0,"sha256":"` + sumHex(nil) + `","sample_hex":"","pad":"` + strings.Repeat("a", MaxLine) + `"}`,
		strings.Replace(line(good1), "hello", "x", 1) + strings.Repeat(" ", MaxLine),
		mod(func(tr *Trip) { tr.At = time.Time{} }),
		mod(func(tr *Trip) { tr.At = time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC) }),
		mod(func(tr *Trip) { tr.Source = "" }),
		mod(func(tr *Trip) { tr.Source = "router.lan" }),
		mod(func(tr *Trip) { tr.Source = "192.168.1.50 " }),
		mod(func(tr *Trip) { tr.Source = "192.168.001.050" }),
		mod(func(tr *Trip) { tr.Source = "192.168.1.50:4444" }),
		mod(func(tr *Trip) { tr.Source = "0.0.0.0" }),
		mod(func(tr *Trip) { tr.Source = "::1" }),
		mod(func(tr *Trip) { tr.Source = "::ffff:192.168.1.50" }),
		mod(func(tr *Trip) { tr.Source = "fe80::1%eth0" }),
		mod(func(tr *Trip) { tr.Source = "10.0.0.1\u202e" }),
		mod(func(tr *Trip) { tr.Port = 22 }),
		mod(func(tr *Trip) { tr.Port = 0 }),
		mod(func(tr *Trip) { tr.Port = -23 }),
		mod(func(tr *Trip) { tr.Port = 65536 + 23 }),
		mod(func(tr *Trip) { tr.Bytes = -1 }),
		mod(func(tr *Trip) { tr.Bytes = MaxRead + 1 }),
		mod(func(tr *Trip) { tr.Bytes = 4 }),
		mod(func(tr *Trip) { tr.SHA256 = "" }),
		mod(func(tr *Trip) { tr.SHA256 = strings.ToUpper(tr.SHA256) }),
		mod(func(tr *Trip) { tr.SHA256 = sumHex([]byte("other")) }),
		mod(func(tr *Trip) { tr.SHA256 = tr.SHA256[:62] + "zz" }),
		mod(func(tr *Trip) { tr.Sample = "hello" }),
		mod(func(tr *Trip) { tr.Sample = strings.ToUpper(hex.EncodeToString([]byte("jello"))) }),
		mod(func(tr *Trip) { tr.Sample = tr.Sample + "00" }),
		mod(func(tr *Trip) { tr.Sample = "<b>&lt;" }),
		func() string { tr := good2; tr.Sample += "ff"; return line(tr) }(),
		func() string { tr := good2; tr.Sample = tr.Sample[:126]; return line(tr) }(),
	}
	var all []string
	all = append(all, line(good1))
	all = append(all, bad...)
	all = append(all, line(good2), line(good3))
	p := filepath.Join(env, LogName)
	if err := os.WriteFile(p, []byte(strings.Join(all, "\n")+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	got, dropped, err := ReadTrips(env, MaxTripsRead)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != good1 || got[1] != good2 || got[2] != good3 {
		t.Errorf("ReadTrips kept %d trips: %+v", len(got), got)
	}
	if dropped != len(bad) {
		t.Errorf("%d lines dropped, want %d", dropped, len(bad))
	}
	for i, l := range bad {
		var tr Trip
		if len(l) <= MaxLine && strict([]byte(l), &tr) && validTrip(tr) {
			t.Errorf("bad line %d was taken: %.80s", i, l)
		}
	}

	// Only the last n lines, however long the file is.
	if got, dropped, _ := ReadTrips(env, 2); len(got) != 2 || dropped != 0 || got[0] != good2 || got[1] != good3 {
		t.Errorf("ReadTrips(2) = %+v, %d", got, dropped)
	}
	if got, _, _ := ReadTrips(env, 0); got != nil {
		t.Errorf("ReadTrips(0) = %+v", got)
	}
	var big bytes.Buffer
	for i := 0; i < 20000; i++ {
		big.WriteString(line(tripOf("10.0.0.1", 23, []byte(strconv.Itoa(i)), at)) + "\n")
	}
	os.WriteFile(p, big.Bytes(), 0o640)
	got, dropped, err = ReadTrips(env, 1<<30)
	if err != nil || len(got) != MaxTripsRead || dropped != 0 {
		t.Fatalf("ReadTrips of a long log = %d trips, %d dropped, %v", len(got), dropped, err)
	}
	if want := tripOf("10.0.0.1", 23, []byte("19999"), at); got[len(got)-1] != want {
		t.Errorf("the last trip read is not the last written")
	}
	// A file that is one endless line costs no more than the tail of it.
	os.WriteFile(p, bytes.Repeat([]byte("A"), 3<<20), 0o640)
	if got, dropped, err := ReadTrips(env, 5); err != nil || len(got) != 0 || dropped > 5 {
		t.Errorf("ReadTrips of one endless line = %d, %d, %v", len(got), dropped, err)
	}

	// No log is no trips; something else at that name is not read.
	if got, dropped, err := ReadTrips(t.TempDir(), 10); got != nil || dropped != 0 || err != nil {
		t.Errorf("ReadTrips with no log = %v, %d, %v", got, dropped, err)
	}
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, LogName), 0o750)
	if _, _, err := ReadTrips(dir, 10); err == nil {
		t.Error("a folder at the log's name was read")
	}
}

func TestLoadStatusRefusesGarbage(t *testing.T) {
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	good := Status{At: at.Add(time.Minute), Since: at, Version: "0.3.24", PID: 4242, Addresses: []string{"192.168.1.20", "100.101.102.103"},
		Ports: []int{2222, 23}, Connections: 7, Trips: 5, Refused: 1, Unlogged: 1, LogRotations: 1}
	env := t.TempDir()
	if _, err := LoadStatus(env); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("LoadStatus with no file = %v, want os.ErrNotExist", err)
	}
	if err := saveStatus(env, good); err != nil {
		t.Fatal(err)
	}
	got, err := LoadStatus(env)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(good)
	if string(a) != string(b) {
		t.Errorf("LoadStatus = %s, want %s", a, b)
	}
	if !Running(got, got.At.Add(time.Minute)) || Running(got, got.At.Add(StaleAfter)) || Running(got, got.At.Add(-time.Hour)) {
		t.Error("Running does not follow the heartbeat's age")
	}
	stopped := got
	stopped.Stopped = true
	if Running(stopped, got.At) {
		t.Error("Running = true for a status that says it stopped")
	}

	p := filepath.Join(env, StatusName)
	mod := func(f func(*Status)) []byte {
		st := good
		st.Addresses = append([]string(nil), good.Addresses...)
		st.Ports = append([]int(nil), good.Ports...)
		f(&st)
		b, _ := json.Marshal(st)
		return b
	}
	for i, raw := range [][]byte{
		nil,
		[]byte("garbage"),
		[]byte("{}"),
		append(mod(func(*Status) {}), []byte(` {"again":1}`)...),
		bytes.Replace(mod(func(*Status) {}), []byte("}"), []byte(`,"note":"x"}`), 1),
		append(mod(func(*Status) {}), bytes.Repeat([]byte(" "), maxStatusBytes)...),
		mod(func(st *Status) { st.At = time.Time{} }),
		mod(func(st *Status) { st.Since = st.At.Add(time.Hour) }),
		mod(func(st *Status) { st.Version = "1.0 <script>" }),
		mod(func(st *Status) { st.Version = "v\u202e1" }),
		mod(func(st *Status) { st.Version = strings.Repeat("1", 41) }),
		mod(func(st *Status) { st.PID = -1 }),
		mod(func(st *Status) { st.Addresses = nil }),
		mod(func(st *Status) { st.Addresses = []string{"0.0.0.0"} }),
		mod(func(st *Status) { st.Addresses = []string{"8.8.8.8"} }),
		mod(func(st *Status) { st.Addresses = []string{"127.0.0.1"} }),
		mod(func(st *Status) { st.Addresses = []string{"::"} }),
		mod(func(st *Status) { st.Addresses = []string{"my-pc"} }),
		mod(func(st *Status) { st.Addresses = []string{"192.168.1.20:2222"} }),
		mod(func(st *Status) { st.Addresses = []string{"192.168.01.20"} }),
		mod(func(st *Status) {
			st.Addresses = strings.Split(strings.Repeat("10.0.0.1 ", MaxAddrs+1), " ")[:MaxAddrs+1]
		}),
		mod(func(st *Status) { st.Ports = nil }),
		mod(func(st *Status) { st.Ports = []int{22} }),
		mod(func(st *Status) { st.Ports = []int{23, 23} }),
		mod(func(st *Status) { st.Ports = []int{21, 23, 2222, 2323} }),
		mod(func(st *Status) { st.Ports = []int{65536 + 23} }),
		mod(func(st *Status) { st.AddressesSkipped = -1 }),
		bytes.Replace(mod(func(*Status) {}), []byte(`"connections":7`), []byte(`"connections":-7`), 1),
		bytes.Replace(mod(func(*Status) {}), []byte(`"pid":4242`), []byte(`"pid":"4242"`), 1),
	} {
		if err := os.WriteFile(p, raw, 0o640); err != nil {
			t.Fatal(err)
		}
		st, err := LoadStatus(env)
		if err == nil {
			t.Errorf("garbage %d was taken: %.100s", i, raw)
		}
		if len(st.Addresses) != 0 || st.Version != "" {
			t.Errorf("garbage %d: something of it came back with the error", i)
		}
		if err != nil && (strings.Contains(err.Error(), "script") || strings.Contains(err.Error(), "garbage")) {
			t.Errorf("garbage %d: the error repeats the file: %v", i, err)
		}
	}
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, StatusName), 0o750)
	if _, err := LoadStatus(dir); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Errorf("a folder at the status's name: %v", err)
	}
}

// ---- the source itself ----

// TestSourceStaysDull fails when this package starts to do more than it may:
// run a program, speak HTTP, or look at what a caller's bytes say.
func TestSourceStaysDull(t *testing.T) {
	mayImport := map[string]bool{
		"bytes": true, "context": true, "crypto/sha256": true, "encoding/hex": true, "encoding/json": true,
		"errors": true, "io": true, "net": true, "net/netip": true, "os": true, "path/filepath": true,
		"regexp": true, "sort": true, "strconv": true, "strings": true, "sync": true, "time": true,
		"whitehat/internal/safefile": true,
	}
	// The file that holds the listener may import less: nothing that scans,
	// matches or decodes.
	notInListener := map[string]bool{"bytes": true, "regexp": true}
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seenListener := false
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range f.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			switch {
			case p == "os/exec" || p == "net/http" || strings.HasPrefix(p, "net/http/") || p == "plugin" || p == "syscall" || p == "unsafe":
				t.Errorf("%s imports %s: the decoy port runs nothing and speaks no protocol", name, p)
			case !mayImport[p]:
				t.Errorf("%s imports %s, which is not on this package's list; add it there only if it cannot read a caller's bytes", name, p)
			}
			if im.Name != nil {
				t.Errorf("%s imports %s under another name, which hides it from this test", name, p)
			}
		}
		listens := false
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Accept" || sel.Sel.Name == "Listen") {
				listens = true
			}
			return true
		})
		if !listens {
			continue
		}
		if name != "decoyport.go" {
			t.Errorf("%s listens; only decoyport.go may", name)
			continue
		}
		seenListener = true
		for _, im := range f.Imports {
			if p, _ := strconv.Unquote(im.Path.Value); notInListener[p] {
				t.Errorf("%s imports %s", name, p)
			}
		}
		checkListener(t, fset, f)
	}
	if !seenListener {
		t.Fatal("decoyport.go was not checked")
	}
}

// checkListener holds that the bytes a caller sent are touched in one
// function, by three calls: the read, the hash and the hex.
func checkListener(t *testing.T, fset *token.FileSet, f *ast.File) {
	name := func(e ast.Expr) string {
		switch x := e.(type) {
		case *ast.Ident:
			return x.Name
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok {
				return id.Name + "." + x.Sel.Name
			}
			return "." + x.Sel.Name
		}
		return ""
	}
	mayTouch := map[string]bool{"c.Read": true, "sha256.Sum256": true, "hex.EncodeToString": true}
	reads, bufs := 0, 0
	for _, d := range f.Decls {
		fn, isFunc := d.(*ast.FuncDecl)
		where := "a declaration"
		if isFunc {
			where = fn.Name.Name
		}
		var stack []ast.Node
		ast.Inspect(d, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			switch x := n.(type) {
			case *ast.CallExpr:
				fun := name(x.Fun)
				sel := fun[strings.LastIndex(fun, ".")+1:]
				switch {
				case fun == "string":
					t.Errorf("%s: %s turns bytes into text", fset.Position(x.Pos()), where)
				case fun == "json.Unmarshal" || fun == "json.NewDecoder" || fun == "json.Valid" ||
					strings.HasPrefix(fun, "fmt.") || strings.HasPrefix(fun, "bufio.") ||
					(strings.HasPrefix(fun, "strconv.") && fun != "strconv.Itoa") ||
					strings.HasPrefix(fun, "hex.Decode") || strings.HasPrefix(fun, "strings.Split") || fun == "strings.Fields" ||
					strings.HasPrefix(fun, "netip.Parse") || strings.HasPrefix(fun, "net.Parse") ||
					strings.HasPrefix(fun, "net.Lookup") || strings.HasPrefix(fun, "os.Start") ||
					fun == "net.Dial" || fun == "net.DialTCP" || fun == "net.DialUDP" || fun == "net.ListenPacket" || fun == "net.ListenUDP":
					t.Errorf("%s: %s calls %s, which the listener's file may not", fset.Position(x.Pos()), where, fun)
				case sel == "ReadAll" || sel == "ReadFull" || sel == "ReadFrom" || sel == "Copy" || sel == "CopyN" ||
					sel == "NewReader" || sel == "NewScanner" || sel == "ReadString" || sel == "ReadLine" || sel == "LookupAddr":
					t.Errorf("%s: %s calls %s", fset.Position(x.Pos()), where, fun)
				case sel == "Read":
					reads++
					if where != "sample" {
						t.Errorf("%s: %s reads; only sample may", fset.Position(x.Pos()), where)
					}
				case fun == "net.DialTimeout" && where != "bind":
					t.Errorf("%s: %s connects out; only bind's look at its own port may", fset.Position(x.Pos()), where)
				}
			case *ast.Ident:
				if x.Name != "buf" {
					break
				}
				bufs++
				if where != "sample" {
					t.Errorf("%s: buf is used in %s; the bytes read must stay in sample", fset.Position(x.Pos()), where)
					break
				}
				if _, decl := stack[len(stack)-2].(*ast.ValueSpec); decl {
					break
				}
				for i := len(stack) - 2; ; i-- {
					if i < 0 {
						t.Errorf("%s: buf is used outside any call", fset.Position(x.Pos()))
						break
					}
					if call, ok := stack[i].(*ast.CallExpr); ok {
						if !mayTouch[name(call.Fun)] {
							t.Errorf("%s: buf is handed to %s", fset.Position(x.Pos()), name(call.Fun))
						}
						break
					}
					if _, ok := stack[i].(*ast.ReturnStmt); ok {
						t.Errorf("%s: buf is returned", fset.Position(x.Pos()))
						break
					}
				}
			}
			return true
		})
		if isFunc && fn.Name.Name == "sample" {
			var res []string
			for _, r := range fn.Type.Results.List {
				for range max(1, len(r.Names)) {
					res = append(res, name(r.Type))
				}
			}
			if strings.Join(res, ",") != "int,string,string" {
				t.Errorf("sample returns (%s); it may return a count and two hex strings", strings.Join(res, ","))
			}
		}
	}
	if reads != 1 {
		t.Errorf("%d calls to Read in the listener's file, want the one in sample", reads)
	}
	if bufs != 4 {
		t.Errorf("buf is named %d times in sample, want 4: declared, read into, hashed, hexed", bufs)
	}
}
