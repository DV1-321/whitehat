package view

import (
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func addrs(s ...string) (out []netip.Addr) {
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestPick(t *testing.T) {
	got, err := Pick([]Iface{
		{Name: "Ethernet", Addrs: addrs("192.0.2.10", "fe80::1")},
		{Name: "Tailscale", Addrs: addrs("100.101.102.103")},
	})
	if err != nil || got.String() != "100.101.102.103" {
		t.Fatalf("by name: %v %v", got, err)
	}
	got, err = Pick([]Iface{{Name: "utun4", Addrs: addrs("fd7a:115c:a1e0::1234", "100.64.0.9")}})
	if err != nil || got.String() != "100.64.0.9" {
		t.Fatalf("by IPv6 range: %v %v", got, err)
	}
	// A provider's shared range on an ordinary interface is not Tailscale.
	if a, err := Pick([]Iface{{Name: "wwan0", Addrs: addrs("100.70.1.2", "2001:db8::1")}}); err == nil {
		t.Fatalf("provider address accepted: %v", a)
	}
	if _, err := Pick([]Iface{{Name: "tailscale0", Addrs: addrs("fd7a:115c:a1e0::1")}}); err == nil {
		t.Fatal("an interface without an IPv4 address was accepted")
	}
	if _, err := Pick(nil); err == nil {
		t.Fatal("no interface was accepted")
	}
}

func TestIsTailnet(t *testing.T) {
	for a, want := range map[string]bool{"100.64.0.1": true, "100.127.255.254": true, "::ffff:100.100.1.1": true, "fd7a:115c:a1e0::9": true,
		"100.128.0.1": false, "100.63.255.255": false, "127.0.0.1": false, "192.168.1.5": false, "::1": false, "fd7a:115c:a1e1::1": false} {
		if IsTailnet(netip.MustParseAddr(a)) != want {
			t.Errorf("%s: want %v", a, want)
		}
	}
}

func TestLink(t *testing.T) {
	dir := t.TempDir()
	a, err := Link(dir, false)
	if err != nil || !linkRe.MatchString(a) {
		t.Fatalf("%q %v", a, err)
	}
	if b, _ := Link(dir, false); b != a {
		t.Fatalf("the link changed between starts: %q %q", a, b)
	}
	c, _ := Link(dir, true)
	if c == a || !linkRe.MatchString(c) {
		t.Fatalf("a fresh link is the old one: %q", c)
	}
	// The note of a running view gives the whole link; another address does not.
	if _, _, ok := Serving(dir); ok {
		t.Error("a view is said to be served before any note")
	}
	SetServing(dir, "192.168.1.5:47700")
	if _, _, ok := Serving(dir); ok {
		t.Error("an address outside Tailscale was taken")
	}
	SetServing(dir, "100.101.102.103:47700")
	if host, url, ok := Serving(dir); !ok || host != "100.101.102.103:47700" || url != "http://100.101.102.103:47700/"+c+"/" {
		t.Errorf("serving: %q %q %v", host, url, ok)
	}
	SetServing(dir, "")
	if _, _, ok := Serving(dir); ok {
		t.Error("the note stayed")
	}
	if err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := Remove(dir); err != nil {
		t.Fatalf("removing twice: %v", err)
	}
	if d, _ := Link(dir, false); d == c {
		t.Fatal("a removed link came back")
	}
}

func TestHandler(t *testing.T) {
	const link = "abcdefghijklmnop"
	renders := 0
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s := &Server{Host: "100.101.102.103:47700", Link: link, Now: func() time.Time { return now },
		Render: func(time.Time) ([]byte, error) { renders++; return []byte("<html>overview</html>"), nil }}
	do := func(method, host, remote, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+host+path, nil)
		r.Host, r.RemoteAddr = host, remote
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	const host, phone = "100.101.102.103:47700", "100.99.1.2:50000"

	w := do("GET", host, phone, "/"+link+"/")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "overview") {
		t.Fatalf("the right link: %d %s", w.Code, w.Body)
	}
	h := w.Header()
	if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") || strings.Contains(h.Get("Content-Security-Policy"), "script") ||
		h.Get("Referrer-Policy") != "no-referrer" || h.Get("Cache-Control") != "no-store" || len(h["Set-Cookie"]) != 0 {
		t.Fatalf("headers: %v", h)
	}
	if w := do("GET", host, "[fd7a:115c:a1e0::5]:40000", "/"+link+"/"); w.Code != 200 {
		t.Fatalf("a Tailscale IPv6 caller: %d", w.Code)
	}

	for name, w := range map[string]*httptest.ResponseRecorder{
		"wrong link":         do("GET", host, phone, "/abcdefghijklmnoq/"),
		"no link":            do("GET", host, phone, "/"),
		"no closing slash":   do("GET", host, phone, "/"+link),
		"a path under it":    do("GET", host, phone, "/"+link+"/report.md"),
		"caller on the LAN":  do("GET", host, "192.168.1.20:50000", "/"+link+"/"),
		"caller on loopback": do("GET", host, "127.0.0.1:50000", "/"+link+"/"),
		"another name":       do("GET", "evil.example:47700", phone, "/"+link+"/"),
	} {
		if w.Code != 404 || strings.Contains(w.Body.String(), "overview") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		if w := do(m, host, phone, "/"+link+"/"); w.Code != 405 || strings.Contains(w.Body.String(), "overview") {
			t.Errorf("%s: %d", m, w.Code)
		}
	}

	// Many requests in half a minute write the page once.
	before := renders
	for i := 0; i < 20; i++ {
		do("GET", host, phone, "/"+link+"/")
	}
	if renders != before {
		t.Fatalf("rendered %d more times within the half minute", renders-before)
	}
	now = now.Add(31 * time.Second)
	do("GET", host, phone, "/"+link+"/")
	if renders != before+1 {
		t.Fatal("the page was not written again after half a minute")
	}

	// A server whose link is missing serves nothing.
	s.Link = ""
	if w := do("GET", host, phone, "//"); w.Code != 404 {
		t.Fatalf("an empty link: %d", w.Code)
	}
}

// The link and the note of a running view are written beside a planted link,
// never through it.
func TestWritesFollowNoLink(t *testing.T) {
	dir, victim := t.TempDir(), filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{File, File + ".tmp", AtFile} {
		if err := os.Symlink(victim, filepath.Join(dir, name)); err != nil {
			t.Skip("cannot make a symbolic link here:", err)
		}
	}
	if _, err := Link(dir, true); err != nil {
		t.Fatal(err)
	}
	if err := SetServing(dir, "100.101.102.103:47700"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Errorf("written through a link: %q", b)
	}
	if _, _, ok := Serving(dir); !ok {
		t.Error("the note was not written")
	}
}
