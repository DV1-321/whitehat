// Package upnp asks the home router, from inside the home network, which
// ports it forwards from the internet to computers at home.
//
// Many routers let any program at home open a port to the internet without
// asking anyone, through a feature called UPnP (Universal Plug and Play). A
// game, a camera or a file-sharing program may have opened one years ago,
// and nobody remembers it. This package finds the router with one search on
// the home network, reads the router's description of itself, and asks it
// for its list of forwards, one entry at a time. None of that changes
// anything on the router.
//
// The router is changed only by Close, which removes one forward, and by
// Reopen, which puts back a forward that Close removed (the undo). Nothing in
// this package calls them by itself: they are meant to be called only when
// the owner presses the button for that one forward.
//
// Everything a router or any other device sends back is treated as
// untrusted. whitehat only talks to a home-network address (10.x.x.x,
// 172.16.x.x to 172.31.x.x or 192.168.x.x) written as a number, only to the
// device that answered the search, and never follows a redirect, so a false
// answer to the search cannot send it anywhere else. Every answer is limited
// in size and in time, and every text in it is cleaned before anyone sees it.
package upnp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Router is a home router that answered the search and offers its list of
// forwards.
type Router struct {
	// Location is where the router's description was read.
	Location string
	// ControlURL is where the questions about forwards are sent. It is
	// always on the same address and port as Location.
	ControlURL string
	// ServiceType names the router's connection service, such as
	// urn:schemas-upnp-org:service:WANIPConnection:1.
	ServiceType string
	// Name is what the router calls itself, cleaned for display. It may be
	// empty.
	Name string

	client   *http.Client // nil means a client made here
	loopback bool         // only in this package's tests: allow 127.0.0.1
}

// Label is what the router calls itself and where its description was read.
func (r *Router) Label() (name, location string) { return r.Name, r.Location }

// Forward is one port the router forwards from the internet to a computer
// at home.
type Forward struct {
	// RemoteHost is the only internet address the forward accepts. Empty
	// means any address on the internet.
	RemoteHost string `json:"remote_host,omitempty"`
	// ExternalPort is the port that is open on the internet side.
	ExternalPort int `json:"external_port"`
	// Protocol is "TCP" or "UDP".
	Protocol string `json:"protocol"`
	// InternalClient is the home computer the traffic is sent to.
	InternalClient string `json:"internal_client"`
	// InternalPort is the port on that computer.
	InternalPort int `json:"internal_port"`
	// Description is what the program that opened the forward called it.
	Description string `json:"description,omitempty"`
	// Enabled says whether the router is using the forward now.
	Enabled bool `json:"enabled"`
	// LeaseSeconds is how long the forward has left. 0 means it never
	// ends by itself.
	LeaseSeconds int `json:"lease_seconds,omitempty"`
}

// Same says whether f and g name the same forward on the router: the three
// things a router tells forwards apart by.
func (f Forward) Same(g Forward) bool {
	return f.RemoteHost == g.RemoteHost && f.ExternalPort == g.ExternalPort && f.Protocol == g.Protocol
}

// Options change how Discover looks for the router. The zero value searches
// the real network.
type Options struct {
	// Gateway is this computer's default gateway, when the caller knows
	// it. Its answer is tried first, and the search is also sent straight
	// to it, which helps on computers with more than one network adapter.
	Gateway netip.Addr

	// Search sends the search messages and returns every answer that came
	// back within the wait. Nil means the real network; tests set it.
	Search func(ctx context.Context, probes []Probe, wait time.Duration) ([]Answer, error)

	// HTTP reads the description and asks the questions that follow. Nil
	// means a client made here. Either way redirects are refused and each
	// request has five seconds.
	HTTP *http.Client

	loopback bool // only in this package's tests: allow 127.0.0.1
}

// Probe is one search message and where it is sent.
type Probe struct {
	To   netip.AddrPort
	Data []byte
}

// Answer is one reply to the search and the address it came from.
type Answer struct {
	From netip.Addr
	Data []byte
}

// ErrNoRouter means nothing on the home network answered the search for a
// router. That is what a router with UPnP switched off looks like, so it is
// the usual answer, not a failure.
var ErrNoRouter = errors.New("no router answered the search, so UPnP is most likely switched off on the router")

const (
	searchWait     = 3 * time.Second
	requestTimeout = 5 * time.Second
	maxDescription = 64 << 10
	maxSOAP        = 16 << 10
	maxIndex       = 256
	maxText        = 200
	maxAnswers     = 64
	maxFetches     = 8
	maxURL         = 1024
)

var ssdpGroup = netip.MustParseAddrPort("239.255.255.250:1900")

var searchTargets = []string{
	"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
	"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
}

// serviceTypes are the connection services that list forwards, the most
// preferred first.
var serviceTypes = []string{
	"urn:schemas-upnp-org:service:WANIPConnection:2",
	"urn:schemas-upnp-org:service:WANIPConnection:1",
	"urn:schemas-upnp-org:service:WANPPPConnection:1",
}

func serviceRank(serviceType string) int {
	for i, s := range serviceTypes {
		if s == serviceType {
			return i
		}
	}
	return -1
}

// Discover searches the home network for a router that offers UPnP and
// reads its description. It returns ErrNoRouter when nothing answers, and
// another error when something answered but could not be used.
func Discover(ctx context.Context, opt Options) (*Router, error) {
	search := opt.Search
	if search == nil {
		search = searchNetwork
	}
	gateway := opt.Gateway.Unmap()
	if !homeAddr(gateway, opt.loopback) {
		gateway = netip.Addr{} // not on the home network: neither asked nor preferred
	}
	answers, err := search(ctx, probes(gateway), searchWait)
	found := candidates(answers, gateway)
	if len(found) == 0 {
		if err != nil {
			return nil, fmt.Errorf("could not search the home network for the router: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNoRouter
	}

	client := safeClient(opt.HTTP)
	var first error
	fetches := 0
	for _, c := range found {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		loc, at, err := homeURL(c.location, opt.loopback)
		if err == nil && at.Addr() != c.from {
			err = fmt.Errorf("the answer from %s points to another device (%s), so whitehat did not follow it", c.from, at.Addr())
		}
		if err == nil && fetches == maxFetches {
			err = fmt.Errorf("too many devices answered; the answer from %s was not read", c.from)
		}
		if err == nil {
			fetches++
			var r *Router
			if r, err = describe(ctx, client, loc, opt.loopback); err == nil {
				return r, nil
			}
		}
		if first == nil {
			first = err
		}
	}
	return nil, fmt.Errorf("%s the search for a router, but none could be used: %w", answered(len(found)), first)
}

func answered(n int) string {
	if n == 1 {
		return "one device answered"
	}
	return strconv.Itoa(n) + " devices answered"
}

// probes are the search messages: one to every device on the home network
// for each kind of router, and the same straight to the gateway when it is
// known.
func probes(gateway netip.Addr) []Probe {
	var out []Probe
	for _, st := range searchTargets {
		out = append(out, Probe{To: ssdpGroup, Data: searchMessage(ssdpGroup.String(), st, true)})
	}
	if gateway.IsValid() {
		to := netip.AddrPortFrom(gateway, 1900)
		for _, st := range searchTargets {
			// A search sent to one device carries no wait time (MX).
			out = append(out, Probe{To: to, Data: searchMessage(to.String(), st, false)})
		}
	}
	return out
}

func searchMessage(host, st string, multicast bool) []byte {
	var b strings.Builder
	b.WriteString("M-SEARCH * HTTP/1.1\r\n")
	b.WriteString("HOST: " + host + "\r\n")
	b.WriteString("MAN: \"ssdp:discover\"\r\n")
	if multicast {
		b.WriteString("MX: 2\r\n")
	}
	b.WriteString("ST: " + st + "\r\n\r\n")
	return []byte(b.String())
}

type candidate struct {
	from     netip.Addr
	location string
}

// candidates are the distinct locations in the answers, the gateway's first.
func candidates(answers []Answer, gateway netip.Addr) []candidate {
	var first, rest []candidate
	seen := map[string]bool{}
	for _, a := range answers {
		loc, ok := parseAnswer(a.Data)
		if !ok || seen[loc] {
			continue
		}
		seen[loc] = true
		c := candidate{from: a.From.Unmap(), location: loc}
		if gateway.IsValid() && c.from == gateway {
			first = append(first, c)
		} else {
			rest = append(rest, c)
		}
	}
	return append(first, rest...)
}

// parseAnswer reads the LOCATION of one reply to the search. Only a
// successful reply counts.
func parseAnswer(data []byte) (string, bool) {
	if len(data) > 8<<10 {
		data = data[:8<<10]
	}
	lines := strings.Split(string(data), "\n")
	status := strings.Fields(lines[0])
	if len(status) < 2 || !strings.HasPrefix(strings.ToUpper(status[0]), "HTTP/1.") || status[1] != "200" {
		return "", false
	}
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(name), "LOCATION") {
			value = strings.TrimSpace(value)
			return value, value != ""
		}
	}
	return "", false
}

// searchNetwork sends the probes from one UDP socket and collects the
// answers until the wait is over.
func searchNetwork(ctx context.Context, probes []Probe, wait time.Duration) ([]Answer, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(wait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Now()) })
	defer stop()

	sent := 0
	var sendErr error
	for _, p := range probes {
		if _, err := conn.WriteToUDPAddrPort(p.Data, p.To); err != nil {
			sendErr = err
			continue
		}
		sent++
	}
	if sent == 0 {
		return nil, sendErr
	}

	var answers []Answer
	buf := make([]byte, 4096)
	failures := 0
	for len(answers) < maxAnswers {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return answers, ctx.Err()
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			// A device that refused the probe sent straight to it
			// can show up here; the others may still answer.
			if failures++; failures > 8 {
				return answers, err
			}
			continue
		}
		answers = append(answers, Answer{From: from.Addr().Unmap(), Data: append([]byte(nil), buf[:n]...)})
	}
	return answers, nil
}

// homeAddr says whether a is a home-network IPv4 address.
func homeAddr(a netip.Addr, loopback bool) bool {
	return a.Is4() && (a.IsPrivate() || loopback && a.IsLoopback())
}

// homeURL checks that raw is a plain http address of a home-network device
// written as a number, and returns it with its address and port. Names,
// internet addresses, this computer itself (127.0.0.1) and the link-local
// range 169.254.x.x are refused: a home router is never there, and the
// link-local range is where cloud computers keep their secrets.
func homeURL(raw string, loopback bool) (*url.URL, netip.AddrPort, error) {
	if len(raw) > maxURL {
		return nil, netip.AddrPort{}, errors.New("the address it gave is too long to be a router's")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return nil, netip.AddrPort{}, fmt.Errorf("%q is not an address whitehat can read", clean(raw))
	}
	if u.Scheme != "http" {
		return nil, netip.AddrPort{}, fmt.Errorf("%q is not a plain http address, which is all a router's UPnP uses", clean(raw))
	}
	if u.User != nil {
		return nil, netip.AddrPort{}, fmt.Errorf("%q carries a user name, which a router's UPnP never does", clean(raw))
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || !addr.Is4() {
		return nil, netip.AddrPort{}, fmt.Errorf("%q does not give a home-network address as a number, so whitehat did not follow it", clean(raw))
	}
	if !homeAddr(addr, loopback) {
		return nil, netip.AddrPort{}, fmt.Errorf("%s is not a home-network address, so whitehat did not follow it", addr)
	}
	port := 80
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, netip.AddrPort{}, fmt.Errorf("%q has no usable port", clean(raw))
		}
		port = n
	}
	u.Fragment, u.RawFragment = "", ""
	return u, netip.AddrPortFrom(addr, uint16(port)), nil
}

// clean makes a text from the router fit to show: line breaks and tabs
// become spaces, other control characters and the characters that turn text
// around are dropped, and it is cut at 200 characters.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			b.WriteByte(' ')
		case unicode.IsControl(r) || turnsText(r):
		default:
			b.WriteRune(r)
		}
	}
	s = strings.TrimSpace(b.String())
	if utf8.RuneCountInString(s) > maxText {
		s = strings.TrimSpace(string([]rune(s)[:maxText]))
	}
	return s
}

// turnsText says whether r changes the direction text is shown in, which
// can make a text look like something it is not.
func turnsText(r rune) bool {
	return r == 0x061C || r == 0x200E || r == 0x200F ||
		r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069
}

// fitText says why s cannot be sent to the router, or nil when it can.
func fitText(what, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("the %s is not valid text", what)
	}
	if utf8.RuneCountInString(s) > maxText {
		return fmt.Errorf("the %s is longer than %d characters", what, maxText)
	}
	for _, r := range s {
		if unicode.IsControl(r) || turnsText(r) {
			return fmt.Errorf("the %s holds a control character", what)
		}
	}
	return nil
}
