// Package view serves the overview, without any button, to the owner's other
// devices on a Tailscale network: a phone, for example.
//
// It is separate from "whitehat ui" on purpose. That page has buttons and is
// served to the computer it runs on only. This one can be reached from another
// device, so it can do nothing: it answers GET for one page and has no form,
// no script, no cookie and no way to run a command.
//
// One thing can be added, and only when the charter says so (remote_answers:
// questions): a yes and a no under each question whitehat asks its owner.
// Such an answer is one more line among the owner's decisions. It closes no
// finding, starts no fix and runs nothing. The request holds a yes or a no and
// a value that stands for one question as it was shown; it never holds the
// finding's name, a note or any other text. See Server.Answer.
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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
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

// AtFile holds the address and port "whitehat view" serves on while it runs,
// so that the Settings page of "whitehat ui" can show the whole link as a
// code for the phone's camera. It is removed when the view ends.
const AtFile = "view-at"

// SetServing notes where the view is served; host "" takes the note away.
func SetServing(env, host string) error {
	p := filepath.Join(env, AtFile)
	if host == "" {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return os.WriteFile(p, []byte(host+"\n"), 0o600)
}

// Serving returns the whole link of the view, if a view left a note that it
// is served and the note still holds a Tailscale address and a link. Whether
// that view still runs is for the caller to find out.
func Serving(env string) (host, url string, ok bool) {
	b, err := os.ReadFile(filepath.Join(env, AtFile))
	if err != nil || len(b) > 100 {
		return "", "", false
	}
	ap, err := netip.ParseAddrPort(strings.TrimSpace(string(b)))
	if err != nil || !IsTailnet(ap.Addr()) || ap.Port() < 1024 {
		return "", "", false
	}
	lb, err := os.ReadFile(filepath.Join(env, File))
	link := strings.TrimSpace(string(lb))
	if err != nil || !linkRe.MatchString(link) {
		return "", "", false
	}
	return ap.String(), "http://" + ap.String() + "/" + link + "/", true
}

// Remove ends the link: nothing can be opened until a new one is made.
func Remove(env string) error {
	err := os.Remove(filepath.Join(env, File))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

const (
	policy = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	// With answers the page may post to itself, and to nothing else.
	policyAnswers = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

	// MaxAnswers is how many answers are taken in one hour. Whitehat asks a
	// handful of questions; more than this is not the owner.
	MaxAnswers = 30
)

var tokenRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Secret makes the key Token signs with. It lives as long as the program, so
// a page from before a restart can no longer answer.
func Secret() ([]byte, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return b, err
}

// Token is what a question's buttons carry: it stands for one finding and the
// evidence it rested on when the page was written. When the evidence moves,
// the token no longer matches anything, so an old page cannot answer a
// question that has changed since.
func Token(secret []byte, key string, evidence []string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(key))
	for _, e := range evidence {
		m.Write([]byte{0})
		m.Write([]byte(e))
	}
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// ErrGone is what Answer returns when the token matches no question asked now.
var ErrGone = errors.New("that question is no longer asked")

// Server answers for one environment.
type Server struct {
	Host   string // address and port this program listens on, as a browser sends it
	Link   string // the random part of the link
	Render func(now time.Time) ([]byte, error)
	Now    func() time.Time
	// Answer, when set, takes the owner's yes (true) or no to the question a
	// token stands for. Nil: the page is read-only and every POST is refused.
	Answer func(token string, yes bool) error
	// Fix, when set, starts the built-in fix of the finding a token stands
	// for (charter: remote_answers: fixes). Nil: no fix starts from this page.
	// What it starts, and that it needs no approval at the computer, is for
	// the caller to decide from the token; the request names no finding.
	Fix func(token string) error
	// Can, when set, is asked on each request whether answers are allowed
	// now (the charter may have changed since the start). Nil: they are.
	Can func() bool

	mu      sync.Mutex
	page    []byte
	at      time.Time
	answers []time.Time
}

// room reports whether one more answer fits in this hour, and counts it.
func (s *Server) room(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.answers[:0]
	for _, t := range s.answers {
		if now.Sub(t) < time.Hour && !now.Before(t) {
			keep = append(keep, t)
		}
	}
	s.answers = keep
	if len(s.answers) >= MaxAnswers {
		return false
	}
	s.answers = append(s.answers, now)
	return true
}

// answer handles the one POST there is. The caller has passed the same three
// checks as a reader of the page.
func (s *Server) answer(w http.ResponseWriter, r *http.Request) {
	// A browser says which page a form was sent from. Only this page may.
	if r.Header.Get("Origin") != "http://"+s.Host {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
		http.Error(w, "not understood", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 2 || len(r.URL.RawQuery) != 0 {
		http.Error(w, "not understood", http.StatusBadRequest)
		return
	}
	q, a := r.PostForm.Get("q"), r.PostForm.Get("a")
	if !tokenRe.MatchString(q) || (a != "yes" && a != "no" && (a != "fix" || s.Fix == nil)) {
		http.Error(w, "not understood", http.StatusBadRequest)
		return
	}
	if !s.room(s.now()) {
		http.Error(w, "too many answers in one hour; answer on the computer", http.StatusTooManyRequests)
		return
	}
	if a == "fix" {
		if err := s.Fix(q); err != nil && !errors.Is(err, ErrGone) {
			http.Error(w, "the fix could not be started; start it on the computer", http.StatusInternalServerError)
			return
		}
	} else if err := s.Answer(q, a == "yes"); err != nil && !errors.Is(err, ErrGone) {
		http.Error(w, "the answer could not be kept", http.StatusInternalServerError)
		return
	}
	// Whether it was kept or the question had gone: show the page as it is now.
	s.mu.Lock()
	s.page = nil
	s.mu.Unlock()
	http.Redirect(w, r, "/"+s.Link+"/", http.StatusSeeOther)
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
		post := r.Method == http.MethodPost && s.Answer != nil
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !post {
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
		if post {
			want += "answer"
		}
		if !linkRe.MatchString(s.Link) || len(r.URL.Path) != len(want) || subtle.ConstantTimeCompare([]byte(r.URL.Path), []byte(want)) != 1 {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		// Only a caller who passed the three checks learns, or changes, more.
		if s.Answer != nil && (s.Can == nil || s.Can()) {
			// "same-origin" keeps the link out of every other site's sight just
			// as well, and lets the browser name this page as a form's sender.
			h.Set("Content-Security-Policy", policyAnswers)
			h.Set("Referrer-Policy", "same-origin")
		} else if post {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "this page is read-only", http.StatusMethodNotAllowed)
			return
		}
		if post {
			s.answer(w, r)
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
