// Package decoyport listens on a port that nothing on the owner's network has
// a reason to connect to. Any connection there is a tripwire: it is written
// down with the address it came from, and the caller is told.
//
// It is the first thing whitehat serves to the local network, and to callers
// it does not know. So it is the dullest network code there can be.
//
// What keeps it narrow:
//   - The ports come from a list in this file (Ports), at most MaxPorts at
//     once. A port that is already in use is an error that names it; no other
//     port is tried in its place.
//   - The addresses come from this computer's own interfaces (Pick): private
//     IPv4 addresses and its Tailscale address, and nothing else. It never
//     listens on every address, on a public address, or on IPv6. No flag and
//     no file can widen that.
//   - What a caller sends is never parsed and never answered. At most MaxRead
//     bytes are read. Of those, a count, a SHA-256 and the first SampleBytes
//     as hex are kept; they are never kept, printed or put in an error as
//     text. What is sent back is nothing, or with Banner one fixed line per
//     port from a table in this file.
//   - Every connection ends after Deadline (or Tarpit, if that is longer).
//     There are at most MaxConns at once and MaxPerSource from one address;
//     the rest are closed at once and only counted.
//   - At most MaxTripsHour trips are written in an hour, and MaxTripsSource
//     from one address; beyond that only a counter grows. The log is put
//     aside at MaxLogBytes, so it and its one older copy stay under twice
//     that.
//   - It runs nothing, and it changes nothing but its own two files in the
//     environment folder. Allowed is asked again and again while it runs;
//     when the answer is no, it stops listening.
//
// What it does not do:
//   - It sees only connections to its own ports. A caller that goes straight
//     to a real service is not seen here.
//   - The address a trip names is the one the connection came from. On a
//     local network that can be forged, so a trip is a reason to look, not
//     proof of who it was. Nothing should be blocked on that address alone.
//   - It is not a honeypot: it imitates no service, keeps no session and
//     learns nothing about what the caller wanted.
//   - Its two files are in the environment folder, where any program of the
//     same user can write. A trip in the log may have been put there by such
//     a program; the readers check its form, not where it came from.
package decoyport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"whitehat/internal/safefile"
)

const (
	// LogName is the trip log and StatusName the heartbeat, both inside the
	// environment folder.
	LogName    = "decoy-port.jsonl"
	StatusName = "decoy-port-status.json"

	MaxPorts       = 3  // ports listened on at once
	MaxAddrs       = 8  // addresses listened on at once
	MaxConns       = 32 // connections held at once
	MaxPerSource   = 4  // of those, from one address
	MaxTripsHour   = 60 // trips written in one hour
	MaxTripsSource = 6  // of those, from one address

	MaxRead     = 512 // bytes read from one connection
	SampleBytes = 64  // of those, kept as hex

	// MaxLogBytes is where the trip log is put aside as LogName + ".1" (the
	// copy before it is replaced) and a new one begun.
	MaxLogBytes = 4 << 20

	DefaultDeadline = 20 * time.Second // how long one connection may last
	MaxDeadline     = 60 * time.Second
	MaxTarpit       = 120 * time.Second

	// AlarmEvery is how often OnTrip is called for one address, at most.
	AlarmEvery = 10 * time.Minute

	alarmQueue  = 16                     // trips that wait for OnTrip; more are dropped and counted
	alarmWait   = 10 * time.Second       // how long Run waits at its end for OnTrip to come back
	beatEvery   = time.Minute            // the heartbeat
	idleCheck   = 5 * time.Second        // Allowed is asked this often when nobody connects
	allowCache  = time.Second            // and no more often than this, however many connect
	probeWait   = 250 * time.Millisecond // the check that nothing answers on a port yet
	acceptPause = 100 * time.Millisecond
	acceptFails = 50 // this many failures in a row and the listener is given up
)

// ports is every port a decoy may be put on: ones that scanners and worms try
// and that a home has no business serving.
var ports = [...]uint16{21, 23, 2222, 2323, 3306, 5900, 8081}

// banners is what Banner sends, and all it ever sends. Nothing here depends
// on what the caller sent.
var banners = map[uint16]string{
	21:   "220 FTP server ready\r\n",
	2222: "SSH-2.0-OpenSSH_9.6\r\n",
}

var (
	private4 = [...]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	// Tailscale gives every device an address in these two ranges.
	tailnet4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnet6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

var (
	// ErrNotAllowed is what Run returns when Allowed says no.
	ErrNotAllowed = errors.New("the charter does not allow the decoy port; it is not listening")
	// ErrAddressGone is what Run returns when this computer no longer has an
	// address it listened on: it moved to another network. Start it again.
	ErrAddressGone = errors.New("this computer no longer has an address the decoy port listened on; it has stopped and must be started again")

	errListener = errors.New("the decoy port could no longer take connections; it has stopped")
)

// Ports returns every port a decoy may be put on.
func Ports() []uint16 { return append([]uint16(nil), ports[:]...) }

func listed(p int) bool {
	for _, q := range ports {
		if int(q) == p {
			return true
		}
	}
	return false
}

// CheckPorts says what is wrong with a choice of ports: none, too many, one
// twice, or one that is not in the list.
func CheckPorts(want []uint16) error {
	if len(want) == 0 {
		return errors.New("no decoy port was chosen; choose from " + portList())
	}
	if len(want) > MaxPorts {
		return errors.New("at most " + strconv.Itoa(MaxPorts) + " decoy ports at once")
	}
	seen := map[uint16]bool{}
	for _, p := range want {
		if !listed(int(p)) {
			return errors.New("port " + strconv.Itoa(int(p)) + " cannot be a decoy port; choose from " + portList())
		}
		if seen[p] {
			return errors.New("port " + strconv.Itoa(int(p)) + " is named twice")
		}
		seen[p] = true
	}
	return nil
}

func portList() string {
	var s []string
	for _, p := range ports {
		s = append(s, strconv.Itoa(int(p)))
	}
	return strings.Join(s, ", ")
}

// Iface is one network interface with its addresses.
type Iface struct {
	Name  string
	Addrs []netip.Addr
}

// bindable reports whether a decoy may listen on a: a private IPv4 address or
// one in Tailscale's range. Never every address, loopback, a public address
// or IPv6.
func bindable(a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	for _, p := range private4 {
		if p.Contains(a) {
			return true
		}
	}
	return tailnet4.Contains(a)
}

// Pick returns the addresses among ifaces that a decoy may listen on, in
// order: every private IPv4 address, and the Tailscale one. 100.64.0.0/10 is
// also used by some internet providers, so that range alone is not enough:
// the interface must carry Tailscale's own IPv6 range too, or be named after
// it.
func Pick(ifaces []Iface) ([]netip.Addr, error) {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, i := range ifaces {
		sure := strings.Contains(strings.ToLower(i.Name), "tailscale")
		for _, a := range i.Addrs {
			if tailnet6.Contains(a.Unmap()) {
				sure = true
			}
		}
		for _, a := range i.Addrs {
			a = a.Unmap().WithZone("")
			if !bindable(a) || seen[a] || (tailnet4.Contains(a) && !sure) {
				continue
			}
			seen[a] = true
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("this computer has no private or Tailscale address for a decoy port to listen on")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

func localIfaces() ([]Iface, error) {
	sys, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var all []Iface
	for _, i := range sys {
		if i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		f := Iface{Name: i.Name}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					f.Addrs = append(f.Addrs, ip)
				}
			}
		}
		all = append(all, f)
	}
	return all, nil
}

// LocalAddrs returns the addresses on this computer that a decoy would listen
// on now.
func LocalAddrs() ([]netip.Addr, error) {
	all, err := localIfaces()
	if err != nil {
		return nil, err
	}
	return Pick(all)
}

// Trip is one connection to a decoy port, as it is written to the log.
// Source is the address the connection came from, written out again by this
// program; nothing in a Trip is text the caller chose.
type Trip struct {
	At     time.Time `json:"at"`
	Source string    `json:"source"`
	Port   int       `json:"port"`
	Bytes  int       `json:"bytes"`      // how many were read, MaxRead at most
	SHA256 string    `json:"sha256"`     // of the bytes read
	Sample string    `json:"sample_hex"` // the first SampleBytes of them
}

// Status is the heartbeat file.
type Status struct {
	At        time.Time `json:"at"`
	Since     time.Time `json:"since"`
	Version   string    `json:"version"`
	PID       int       `json:"pid"`
	Addresses []string  `json:"addresses"`
	Ports     []int     `json:"ports"`
	// AddressesSkipped: this computer has more than MaxAddrs addresses a
	// decoy could listen on; these many are not listened on.
	AddressesSkipped int    `json:"addresses_skipped,omitempty"`
	Connections      uint64 `json:"connections"`
	Trips            uint64 `json:"trips_written"`
	// Refused were closed at once: too many connections, or too many from
	// one address. Unlogged were taken but not written: the hour was full.
	Refused       uint64 `json:"refused_over_limit"`
	Unlogged      uint64 `json:"trips_over_hourly_cap"`
	WriteErrors   uint64 `json:"write_errors,omitempty"`
	AlarmsDropped uint64 `json:"alarms_dropped,omitempty"`
	LogRotations  uint64 `json:"log_rotations,omitempty"`
	// LogStopped: the log is full and could not be put aside, so trips are
	// counted and told to the caller but no longer written.
	LogStopped bool `json:"log_stopped,omitempty"`
	Stopped    bool `json:"stopped,omitempty"` // Run has ended
}

// Server is one decoy. Set the exported fields, then call Run.
type Server struct {
	Env     string   // the environment folder; the two files go here
	Ports   []uint16 // from Ports(), MaxPorts at most
	Version string   // goes into the heartbeat
	Now     func() time.Time
	// OnTrip, when set, is called for a trip that was written, at most once
	// per address in AlarmEvery, on a goroutine of its own. It may take its
	// time: trips wait in a short queue, and when that is full they are
	// dropped from the queue and counted. Listening never waits for it.
	OnTrip func(Trip)
	// Allowed is asked before each connection is taken (at most once a
	// second) and every few seconds when none comes. When it says no the
	// ports close and Run returns ErrNotAllowed. Nil means no.
	Allowed func() bool
	// Deadline ends a connection however little it sent. 0: DefaultDeadline.
	Deadline time.Duration
	// Tarpit holds a connection open, with nothing sent and nothing more
	// read, until this long after it began. 0: none. MaxTarpit at most. A
	// held connection takes one of the MaxConns places.
	Tarpit time.Duration
	// Banner sends the fixed line this file has for a port, if it has one.
	Banner bool

	// For the tests in this package only. Nothing outside it can set them.
	loopback               bool // listen on 127.0.0.1, on ports the system picks
	tick, cache, beatEvery time.Duration
	onBound                func([]bound)
	ifaces                 func() ([]Iface, error)

	mu      sync.Mutex
	running bool
	closing bool
	st      Status
	active  int
	perSrc  map[netip.Addr]int
	conns   map[net.Conn]struct{}
	written []stamp // the trips written in the last hour
	alarmed map[netip.Addr]time.Time
	queue   chan Trip
	wg      sync.WaitGroup // connections being handled

	logMu      sync.Mutex
	logStopped bool

	allowMu sync.Mutex
	allowAt time.Time
	allowOK bool
}

type stamp struct {
	at  time.Time
	src netip.Addr
}

// bound is one listener: the port it stands for and where it listens.
type bound struct {
	Port uint16
	At   string
}

type run struct {
	stop chan struct{}
	once sync.Once
	err  error
}

func (r *run) end(err error) {
	r.once.Do(func() {
		r.err = err
		close(r.stop)
	})
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func or(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

func (s *Server) check() error {
	if s.Env == "" {
		return errors.New("no environment folder was given")
	}
	if err := CheckPorts(s.Ports); err != nil {
		return err
	}
	if s.Deadline < 0 || s.Deadline > MaxDeadline {
		return errors.New("a connection may last " + MaxDeadline.String() + " at most")
	}
	if s.Tarpit < 0 || s.Tarpit > MaxTarpit {
		return errors.New("a connection may be held " + MaxTarpit.String() + " at most")
	}
	return nil
}

// allowed asks Allowed, but not more often than the cache time.
func (s *Server) allowed() bool {
	if s.Allowed == nil {
		return false
	}
	s.allowMu.Lock()
	defer s.allowMu.Unlock()
	if now := time.Now(); s.allowAt.IsZero() || now.Before(s.allowAt) || now.Sub(s.allowAt) >= or(s.cache, allowCache) {
		s.allowOK, s.allowAt = s.Allowed(), now
	}
	return s.allowOK
}

func (s *Server) local() ([]netip.Addr, error) {
	get := localIfaces
	if s.ifaces != nil {
		get = s.ifaces
	}
	all, err := get()
	if err != nil {
		return nil, err
	}
	return Pick(all)
}

// addrs chooses where to listen.
func (s *Server) addrs() (use []netip.Addr, skipped int, err error) {
	if s.loopback {
		return []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1})}, 0, nil
	}
	all, err := s.local()
	if err != nil {
		return nil, 0, err
	}
	for _, a := range all {
		if !bindable(a) { // Pick has checked; this is the last look before a port opens
			return nil, 0, errors.New("the decoy port may not listen on " + a.String())
		}
	}
	if len(all) > MaxAddrs {
		skipped, all = len(all)-MaxAddrs, all[:MaxAddrs]
	}
	return all, skipped, nil
}

// gone reports whether this computer has lost an address that is listened on.
func (s *Server) gone(use []netip.Addr) bool {
	get := localIfaces
	if s.ifaces != nil {
		get = s.ifaces
	}
	all, err := get()
	if err != nil {
		return false // the addresses could not be read: that is not a loss
	}
	now, _ := Pick(all) // none left at all is a loss
	have := map[netip.Addr]bool{}
	for _, a := range now {
		have[a] = true
	}
	for _, a := range use {
		if !have[a] {
			return true
		}
	}
	return false
}

// bind opens one port on one address, or says why not. It never tries
// another port.
func bind(ctx context.Context, at netip.AddrPort) (net.Listener, error) {
	name := "port " + strconv.Itoa(int(at.Port())) + " on " + at.Addr().String()
	if at.Port() != 0 {
		// Windows lets a second program listen on one address of a port that
		// another already serves on every address. So ask first whether
		// anything answers there. Nothing is sent.
		if c, err := net.DialTimeout("tcp4", at.String(), probeWait); err == nil {
			c.Close()
			return nil, errors.New(name + " is already in use: something answers there. Nothing was opened and no other port was tried")
		}
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", at.String())
	if err != nil {
		return nil, errors.New(name + " could not be opened (is it already in use?). No other port was tried: " + err.Error())
	}
	return ln, nil
}

// reset empties what one run keeps. The caller holds s.mu, or nothing runs.
func (s *Server) reset() {
	s.closing = false
	s.st = Status{}
	s.active = 0
	s.perSrc = map[netip.Addr]int{}
	s.conns = map[net.Conn]struct{}{}
	s.written = nil
	s.alarmed = map[netip.Addr]time.Time{}
	s.queue = nil
	if s.OnTrip != nil {
		s.queue = make(chan Trip, alarmQueue)
	}
	s.logMu.Lock()
	s.logStopped = false
	s.logMu.Unlock()
}

// Run listens until ctx is done (it then returns nil), until Allowed says no
// (ErrNotAllowed) or until something makes listening pointless. When it
// returns, every port is closed and every connection ended.
func (s *Server) Run(ctx context.Context) error {
	if err := s.check(); err != nil {
		return err
	}
	if !s.allowed() {
		return ErrNotAllowed
	}
	use, skipped, err := s.addrs()
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("this decoy port is already running")
	}
	s.running = true
	s.reset()
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()

	var lns []net.Listener
	var bnd []bound
	closeAll := func() {
		for _, l := range lns {
			l.Close()
		}
	}
	for _, a := range use {
		for _, p := range s.Ports {
			at := netip.AddrPortFrom(a, p)
			if s.loopback {
				at = netip.AddrPortFrom(a, 0)
			}
			ln, err := bind(ctx, at)
			if err != nil {
				closeAll()
				return err
			}
			lns = append(lns, ln)
			bnd = append(bnd, bound{Port: p, At: ln.Addr().String()})
		}
	}

	now := s.now()
	s.mu.Lock()
	s.st.Since, s.st.PID, s.st.AddressesSkipped = now, os.Getpid(), skipped
	if versionRe.MatchString(s.Version) {
		s.st.Version = s.Version
	}
	for _, a := range use {
		s.st.Addresses = append(s.st.Addresses, a.String())
	}
	for _, p := range s.Ports {
		s.st.Ports = append(s.st.Ports, int(p))
	}
	s.mu.Unlock()
	// No heartbeat, no decoy: one that cannot say it runs is not left running.
	if err := s.beat(false); err != nil {
		closeAll()
		return errors.New("the decoy port's status could not be written, so it did not start: " + err.Error())
	}

	r := &run{stop: make(chan struct{})}
	var alarms chan struct{}
	if s.queue != nil {
		alarms = make(chan struct{})
		go func(q <-chan Trip) {
			defer close(alarms)
			for t := range q {
				s.OnTrip(t)
			}
		}(s.queue)
	}
	var acc sync.WaitGroup
	for i, ln := range lns {
		acc.Add(1)
		go func(ln net.Listener, port uint16) {
			defer acc.Done()
			s.accept(r, ln, port)
		}(ln, bnd[i].Port)
	}
	if s.onBound != nil {
		s.onBound(bnd)
	}

	tick := time.NewTicker(or(s.tick, idleCheck))
	beat := time.NewTicker(or(s.beatEvery, beatEvery))
loop:
	for {
		select {
		case <-r.stop:
			break loop
		case <-ctx.Done():
			r.end(nil)
		case <-tick.C:
			if !s.allowed() {
				r.end(ErrNotAllowed)
			}
		case <-beat.C:
			if !s.loopback && s.gone(use) {
				r.end(ErrAddressGone)
				continue
			}
			s.beat(false)
		}
	}
	tick.Stop()
	beat.Stop()

	s.mu.Lock()
	s.closing = true // from here no connection is taken
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	closeAll()
	acc.Wait()
	s.wg.Wait()
	if s.queue != nil {
		close(s.queue)
		// What waited is still told. An OnTrip that never comes back keeps
		// its one goroutine; Run does not wait for it for ever.
		t := time.NewTimer(alarmWait)
		select {
		case <-alarms:
		case <-t.C:
		}
		t.Stop()
	}
	s.beat(true)
	return r.err
}

// accept takes connections on one listener until the run ends.
func (s *Server) accept(r *run, ln net.Listener, port uint16) {
	fails := 0
	for {
		if !s.allowed() {
			r.end(ErrNotAllowed)
			return
		}
		c, err := ln.Accept()
		if err != nil {
			if fails++; fails >= acceptFails {
				r.end(errListener)
				return
			}
			t := time.NewTimer(acceptPause)
			select {
			case <-r.stop:
				t.Stop()
				return
			case <-t.C:
			}
			continue
		}
		fails = 0
		s.take(r, c, port)
	}
}

// take gives a connection a place, or closes it at once when there is none.
func (s *Server) take(r *run, c net.Conn, port uint16) {
	var src netip.Addr
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		src = ta.AddrPort().Addr().Unmap().WithZone("")
	}
	s.mu.Lock()
	s.st.Connections++
	ok := src.IsValid() && !s.closing && s.active < MaxConns && s.perSrc[src] < MaxPerSource
	if ok {
		s.active++
		s.perSrc[src]++
		s.conns[c] = struct{}{}
		s.wg.Add(1)
	} else {
		s.st.Refused++
	}
	s.mu.Unlock()
	if !ok {
		if tc, isTCP := c.(*net.TCPConn); isTCP {
			tc.SetLinger(0) // gone now, with nothing kept for it
		}
		c.Close()
		return
	}
	go s.handle(r, c, src, port)
}

func (s *Server) release(c net.Conn, src netip.Addr) {
	c.Close()
	s.mu.Lock()
	delete(s.conns, c)
	s.active--
	if s.perSrc[src]--; s.perSrc[src] <= 0 {
		delete(s.perSrc, src)
	}
	s.mu.Unlock()
	s.wg.Done()
}

// sample reads at most MaxRead bytes from c and returns how many there were,
// their SHA-256 and the first SampleBytes, both as hex. The bytes themselves
// never leave this function, and nothing looks at what they say.
func sample(c io.Reader) (n int, sum, head string) {
	var buf [MaxRead]byte
	for i := 0; n < MaxRead && i < MaxRead; i++ {
		m, err := c.Read(buf[n:])
		n += m
		if err != nil {
			break
		}
	}
	h := sha256.Sum256(buf[:n])
	return n, hex.EncodeToString(h[:]), hex.EncodeToString(buf[:min(n, SampleBytes)])
}

// handle is all that ever happens to a connection.
func (s *Server) handle(r *run, c net.Conn, src netip.Addr, port uint16) {
	defer s.release(c, src)
	began, at := time.Now(), s.now()
	c.SetDeadline(began.Add(or(s.Deadline, DefaultDeadline)))
	if s.Banner {
		if b, ok := banners[port]; ok {
			io.WriteString(c, b)
		}
	}
	n, sum, head := sample(c)
	s.record(src, Trip{At: at, Source: src.String(), Port: int(port), Bytes: n, SHA256: sum, Sample: head})
	if hold := s.Tarpit - time.Since(began); s.Tarpit > 0 && hold > 0 {
		t := time.NewTimer(hold)
		select {
		case <-t.C:
		case <-r.stop:
			t.Stop()
		}
	}
}

// room reports whether one more trip from src fits in this hour, and counts
// it. The caller holds s.mu.
func (s *Server) room(now time.Time, src netip.Addr) bool {
	keep, same := s.written[:0], 0
	for _, w := range s.written {
		if now.Sub(w.at) < time.Hour && !now.Before(w.at) {
			keep = append(keep, w)
			if w.src == src {
				same++
			}
		}
	}
	s.written = keep
	if len(s.written) >= MaxTripsHour || same >= MaxTripsSource {
		return false
	}
	s.written = append(s.written, stamp{now, src})
	return true
}

// due reports whether OnTrip is to hear of a trip from src now. The caller
// holds s.mu.
func (s *Server) due(now time.Time, src netip.Addr) bool {
	for a, t := range s.alarmed {
		if now.Sub(t) >= AlarmEvery || now.Before(t) {
			delete(s.alarmed, a)
		}
	}
	_, told := s.alarmed[src]
	return !told
}

// record writes a trip down and tells OnTrip, each within its limits.
func (s *Server) record(src netip.Addr, t Trip) {
	now := s.now()
	s.mu.Lock()
	if !s.room(now, src) {
		s.st.Unlogged++
		s.mu.Unlock()
		return
	}
	if s.queue != nil && s.due(now, src) {
		select {
		case s.queue <- t:
			s.alarmed[src] = now
		default:
			s.st.AlarmsDropped++ // not marked as told: the next trip tries again
		}
	}
	s.mu.Unlock()

	rotated, err := s.appendTrip(t)
	s.mu.Lock()
	if rotated {
		s.st.LogRotations++
	}
	if err != nil {
		s.st.WriteErrors++
	} else {
		s.st.Trips++
	}
	s.mu.Unlock()
}

var errLogFull = errors.New("the trip log is full")

// appendTrip adds one line to the log, putting a full log aside first.
func (s *Server) appendTrip(t Trip) (rotated bool, err error) {
	b, err := json.Marshal(t)
	if err != nil {
		return false, err
	}
	b = append(b, '\n')
	p := filepath.Join(s.Env, LogName)
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if s.logStopped {
		return false, errLogFull
	}
	if st, err := os.Lstat(p); err == nil && st.Size()+int64(len(b)) > MaxLogBytes {
		// A rename replaces what is at the other name; it writes through nothing.
		if err := os.Rename(p, p+".1"); err != nil {
			s.logStopped = true
			return false, errLogFull
		}
		rotated = true
	}
	f, err := safefile.Append(p, 0o640)
	if err != nil {
		return rotated, err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return rotated, err
}

// Status returns the counts as they are now.
func (s *Server) Status() Status {
	s.logMu.Lock()
	stopped := s.logStopped
	s.logMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	st.Addresses = append([]string(nil), st.Addresses...)
	st.Ports = append([]int(nil), st.Ports...)
	st.LogStopped = stopped
	return st
}

// beat writes the heartbeat.
func (s *Server) beat(stopped bool) error {
	st := s.Status()
	st.At, st.Stopped = s.now(), stopped
	return saveStatus(s.Env, st)
}

func saveStatus(env string, st Status) error {
	b, err := json.MarshalIndent(st, "", " ")
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(env, StatusName), append(b, '\n'), 0o640)
}
