// Package view serves the overview, without any button, to the owner's other
// devices on a Tailscale network: a phone, for example.
//
// It is separate from "whitehat ui" on purpose. That page has buttons and is
// served to the computer it runs on only. This one can be reached from another
// device, so it can do nothing: it answers GET for one page and has no form,
// no script, no cookie and no way to run a command.
//
// Three things must all hold before the page is sent:
//   - the request came in on this computer's Tailscale address (the only
//     address this program listens on; there is no flag to choose another),
//   - the caller's own address is a Tailscale one,
//   - the path holds the link's random part, kept in the environment folder.
//
// Tailscale encrypts between the devices, so the page travels as plain HTTP
// inside that tunnel. The owner's tailnet rules decide which devices can
// reach this computer at all; the link is a second lock, not the first.
package view

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// File holds the random part of the link, inside the environment folder.
const File = "view-link"

var (
	// Tailscale gives every device an address in these two ranges.
	tailnet4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnet6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

	linkRe = regexp.MustCompile(`^[a-z2-7]{16}$`)
)

// IsTailnet reports whether a is an address Tailscale hands out.
func IsTailnet(a netip.Addr) bool {
	a = a.Unmap()
	return tailnet4.Contains(a) || tailnet6.Contains(a)
}

// Iface is one network interface with its addresses.
type Iface struct {
	Name  string
	Addrs []netip.Addr
}

// Pick returns the IPv4 Tailscale address among ifaces. 100.64.0.0/10 is also
// used by some internet providers, so the range alone is not enough: the
// interface must carry Tailscale's own IPv6 range too, or be named after it.
func Pick(ifaces []Iface) (netip.Addr, error) {
	for _, i := range ifaces {
		var v4 netip.Addr
		sure := strings.Contains(strings.ToLower(i.Name), "tailscale")
		for _, a := range i.Addrs {
			a = a.Unmap()
			switch {
			case tailnet6.Contains(a):
				sure = true
			case tailnet4.Contains(a) && !v4.IsValid():
				v4 = a
			}
		}
		if sure && v4.IsValid() {
			return v4, nil
		}
	}
	return netip.Addr{}, errors.New("no Tailscale address on this computer; is Tailscale installed, running and signed in?")
}

// LocalAddr finds this computer's Tailscale address.
func LocalAddr() (netip.Addr, error) {
	sys, err := net.Interfaces()
	if err != nil {
		return netip.Addr{}, err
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
	return Pick(all)
}

// Link returns the random part of the link for env, making one when there is
// none or when fresh is set. A fresh one ends the old link.
func Link(env string, fresh bool) (string, error) {
	p := filepath.Join(env, File)
	if !fresh {
		if b, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(b)); linkRe.MatchString(s) {
				return s, nil
			}
		}
	}
	b := make([]byte, 10) // 80 bits, 16 letters: short enough to type on a phone
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	s := strings.ToLower(base32.StdEncoding.EncodeToString(b))
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(s+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		return "", err
	}
	return s, nil
}

// Remove ends the link: nothing can be opened until a new one is made.
func Remove(env string) error {
	err := os.Remove(filepath.Join(env, File))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

const policy = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Server answers for one environment.
type Server struct {
	Host   string // address and port this program listens on, as a browser sends it
	Link   string // the random part of the link
	Render func(now time.Time) ([]byte, error)
	Now    func() time.Time

	mu   sync.Mutex
	page []byte
	at   time.Time
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

// html renders the page at most twice a minute, however often it is asked for.
func (s *Server) html() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.page != nil && now.Sub(s.at) < 30*time.Second && !now.Before(s.at) {
		return s.page, nil
	}
	b, err := s.Render(now)
	if err != nil {
		return nil, err
	}
	s.page, s.at = b, now
	return b, nil
}

// Handler returns the whole site: one page.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Robots-Tag", "noindex, nofollow")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "this page is read-only", http.StatusMethodNotAllowed)
			return
		}
		// A page elsewhere that points a name at this address sends that name.
		if r.Host != s.Host {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !IsTailnet(ap.Addr()) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		// The same answer for every wrong path: nothing says how close it was.
		want := "/" + s.Link + "/"
		if !linkRe.MatchString(s.Link) || len(r.URL.Path) != len(want) || subtle.ConstantTimeCompare([]byte(r.URL.Path), []byte(want)) != 1 {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		b, err := s.html()
		if err != nil {
			http.Error(w, "the overview could not be written", http.StatusInternalServerError)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.Write(b)
	})
}

// HTTP wraps the handler with limits that suit a page reached from outside
// this computer.
func (s *Server) HTTP() *http.Server {
	return &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
}
