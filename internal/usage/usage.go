// Package usage keeps a record, on this computer, of which of its listening
// TCP ports other computers connect to, and since when each account in an
// administrators group has been in it. The live watch adds every check to
// the record (internal/watch, about once a minute), and the assessment reads
// it to find ports and administrator accounts that nobody uses
// (internal/assess).
//
// A port counts as used when a check finds a connection to it from another
// computer. A short connection that opens and closes between two checks is
// not seen, so a port is called unused only after it was watched for at
// least 30 days, on many different days; the finding says so, and closing
// a port is one press to undo.
//
// The record is kept in whitehat's machine-wide folder (internal/admindir),
// where only administrators can change it: the round may close a port by
// itself on the strength of it.
package usage

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/safefile"
	"whitehat/internal/snapshot"
)

// Name is the record's file name in the machine-wide folder.
const Name = "port-use.json"

// Forget is how long a port that is no longer seen listening stays in the
// record.
const Forget = 60 * 24 * time.Hour

// SaveEvery is how often the watch writes the record when nothing new was
// seen; a new port or account is written at once.
const SaveEvery = 15 * time.Minute

// mostPorts bounds the record, should something open ports by the thousand.
const mostPorts = 500

// Port is one TCP port this computer listens on for other computers.
type Port struct {
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"` // the program last seen listening on it
	// First is when the record first saw it listening for other computers,
	// Seen the last time it did.
	First time.Time `json:"first"`
	Seen  time.Time `json:"seen"`
	// Used is the last time a check saw a connection to it from another
	// computer, From that computer's address; zero: never.
	Used time.Time `json:"used,omitempty"`
	From string    `json:"from,omitempty"`
	// Checks counts the checks that saw it listening, Days the different
	// days (UTC) on which one did.
	Checks int `json:"checks"`
	Days   int `json:"days"`
}

// Admin is one account in an administrators group.
type Admin struct {
	Name string `json:"name"`
	// First is when the record first saw the account in the group, without
	// a check since that saw the group without it; Seen the last time.
	First time.Time `json:"first"`
	Seen  time.Time `json:"seen"`
}

// Ledger is the record of one computer.
type Ledger struct {
	Host   string    `json:"host"`
	Since  time.Time `json:"since"` // the first check recorded
	At     time.Time `json:"at"`    // the last check recorded
	Checks int       `json:"checks"`
	Ports  []Port    `json:"ports"`
	Admins []Admin   `json:"admins,omitempty"`

	// File is where the record was read from; not part of the file.
	File string `json:"-"`
}

// New starts an empty record for a host.
func New(host string) *Ledger { return &Ledger{Host: host} }

// Dynamic reports whether a port is in the range the system hands out for
// its own outgoing connections, and for short-lived listeners (Windows' RPC
// end points among them). Those are left out: their numbers change and an
// outgoing connection from one would look like use.
func Dynamic(port int, platform string) bool {
	if platform == "linux" {
		return port >= 32768
	}
	return port >= 49152
}

// Tally adds one check to the record: which ports were listening for other
// computers, which of them had a connection from another computer, and who
// is in an administrators group. It reports whether something new was seen
// (a port or an account), so that the record is written at once.
func (l *Ledger) Tally(s *snapshot.Snapshot, now time.Time) (news bool) {
	if s == nil || !s.Has("listening_ports") {
		return false
	}
	if l.Since.IsZero() {
		l.Since = now
	}
	l.At = now
	l.Checks++
	listening, local := listeners(s)
	news = l.notePorts(listening, inbound(s, listening, local), now)
	if s.Has("admins") && l.noteAdmins(s.Rows("admins"), now) {
		news = true
	}
	return news
}

// Inbound returns, per TCP port a snapshot shows listening for other
// computers, the address of another computer connected to it at that moment.
func Inbound(s *snapshot.Snapshot) map[int]string {
	listening, local := listeners(s)
	return inbound(s, listening, local)
}

// listeners returns the TCP ports the snapshot shows listening for other
// computers, with the program behind each, and the addresses they listen on.
func listeners(s *snapshot.Snapshot) (map[int]string, map[string]bool) {
	listening := map[int]string{}
	local := map[string]bool{}
	for _, row := range s.Rows("listening_ports") {
		port, err := strconv.Atoi(row["port"])
		if row["protocol"] != "6" || err != nil || port <= 0 || port > 65535 || Dynamic(port, s.Platform) || Loopback(row["address"]) {
			continue
		}
		local[clean(row["address"])] = true
		if listening[port] == "" {
			listening[port] = strings.TrimSpace(row["process"])
		}
	}
	return listening, local
}

// inbound returns, per listening port, the address of another computer the
// snapshot shows connected to it.
func inbound(s *snapshot.Snapshot, listening map[int]string, local map[string]bool) map[int]string {
	used := map[int]string{}
	for _, row := range s.Rows("connections") {
		port, err := strconv.Atoi(row["local_port"])
		if row["protocol"] != "6" || err != nil {
			continue
		}
		if _, ok := listening[port]; !ok {
			continue
		}
		from := clean(row["remote_address"])
		if from == "" || Loopback(from) || local[from] || from == clean(row["local_address"]) {
			continue
		}
		used[port] = from
	}
	return used
}

// notePorts adds one check's ports to the record and forgets ports long
// gone. It reports whether a port was new.
func (l *Ledger) notePorts(listening, used map[int]string, now time.Time) (news bool) {
	at := map[int]int{}
	for i, p := range l.Ports {
		at[p.Port] = i
	}
	ports := make([]int, 0, len(listening))
	for p := range listening {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	for _, port := range ports {
		i, ok := at[port]
		if !ok {
			if len(l.Ports) >= mostPorts {
				continue
			}
			l.Ports = append(l.Ports, Port{Port: port, First: now})
			i, news = len(l.Ports)-1, true
		}
		p := &l.Ports[i]
		if !sameDay(p.Seen, now) {
			p.Days++
		}
		p.Seen = now
		p.Checks++
		if listening[port] != "" {
			p.Process = listening[port]
		}
		if from, ok := used[port]; ok {
			p.Used, p.From = now, from
		}
	}
	kept := l.Ports[:0]
	for _, p := range l.Ports {
		if now.Sub(p.Seen) <= Forget {
			kept = append(kept, p)
		}
	}
	l.Ports = kept
	sort.Slice(l.Ports, func(i, j int) bool { return l.Ports[i].Port < l.Ports[j].Port })
	return news
}

// noteAdmins notes who is in an administrators group now. An account that
// left the group starts again when it comes back. It reports whether an
// account was new.
func (l *Ledger) noteAdmins(rows []map[string]string, now time.Time) (news bool) {
	var admins []Admin
	have := map[string]bool{}
	current := map[string]string{}
	for _, row := range rows {
		if n := strings.TrimSpace(row["username"]); n != "" {
			current[strings.ToLower(n)] = n
		}
	}
	for _, a := range l.Admins {
		if _, ok := current[strings.ToLower(a.Name)]; ok {
			a.Seen = now
			admins = append(admins, a)
			have[strings.ToLower(a.Name)] = true
		}
	}
	for k, n := range current {
		if !have[k] {
			admins = append(admins, Admin{Name: n, First: now, Seen: now})
			news = true
		}
	}
	sort.Slice(admins, func(i, j int) bool { return strings.ToLower(admins[i].Name) < strings.ToLower(admins[j].Name) })
	l.Admins = admins
	return news
}

// Find returns a port's entry.
func (l *Ledger) Find(port int) (Port, bool) {
	if l == nil {
		return Port{}, false
	}
	for _, p := range l.Ports {
		if p.Port == port {
			return p, true
		}
	}
	return Port{}, false
}

// AdminSince returns when the record first saw an account in an
// administrators group (without a break since), or zero.
func (l *Ledger) AdminSince(name string) time.Time {
	if l == nil {
		return time.Time{}
	}
	for _, a := range l.Admins {
		if strings.EqualFold(a.Name, name) {
			return a.First
		}
	}
	return time.Time{}
}

// Load reads the record from dir. A missing record is (nil, nil).
func Load(dir string) (*Ledger, error) {
	if dir == "" {
		return nil, nil
	}
	path := filepath.Join(dir, Name)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var l Ledger
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if l.Host == "" {
		return nil, fmt.Errorf("%s: the record names no computer", path)
	}
	for _, p := range l.Ports {
		if p.Port <= 0 || p.Port > 65535 {
			return nil, fmt.Errorf("%s: port %d", path, p.Port)
		}
	}
	l.File = path
	return &l, nil
}

// Save writes the record to dir, readable by everyone and writable by its
// owner only: it holds port numbers, program names and account names.
func (l *Ledger) Save(dir string) error {
	b, err := json.MarshalIndent(l, "", " ")
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(dir, Name), append(b, '\n'), 0o644)
}

// Loopback reports whether an address is this computer's own loopback.
func Loopback(a string) bool {
	ip, err := netip.ParseAddr(clean(a))
	return err == nil && ip.Unmap().IsLoopback()
}

// clean drops brackets and a zone from an address, and makes an IPv4 address
// written as IPv6 plain.
func clean(a string) string {
	a = strings.Trim(strings.TrimSpace(a), "[]")
	if i := strings.IndexByte(a, '%'); i >= 0 {
		a = a[:i]
	}
	if ip, err := netip.ParseAddr(a); err == nil {
		return ip.Unmap().String()
	}
	return a
}

func sameDay(a, b time.Time) bool {
	if a.IsZero() || b.IsZero() {
		return false
	}
	ya, ma, da := a.UTC().Date()
	yb, mb, db := b.UTC().Date()
	return ya == yb && ma == mb && da == db
}
