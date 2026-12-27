package ui

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/notify"
	"whitehat/internal/pool"
	"whitehat/internal/testutil"
)

// ask sends one request as the browser that holds the session's token, with
// the cookies it was given so far, and keeps the cookies it gets back.
func ask(s *Server, jar map[string]string, method, path string, form url.Values) (int, string, http.Header) {
	var r *http.Request
	if method == http.MethodPost {
		r = httptest.NewRequest(method, "http://"+host+keyPath(s, path), strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://"+host)
	} else {
		r = httptest.NewRequest(method, "http://"+host+keyPath(s, path), nil)
	}
	r.AddCookie(&http.Cookie{Name: s.cookie(cookieName), Value: s.pass()})
	for k, v := range jar {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(jar, c.Name)
		} else {
			jar[c.Name] = c.Value
		}
	}
	return w.Code, plain(s, w.Body.String()), plainHeader(s, w.Result().Header)
}

var challengeRe = regexp.MustCompile(`data-challenge="([A-Za-z0-9_-]{43})"`)

func TestWelcomeAndPassphrase(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	ran := 0
	s := &Server{Env: t.TempDir(), Data: t.TempDir(), Token: "tok", Host: host, Now: func() time.Time { return now },
		Run: func(context.Context, []string) (string, error) { ran++; return "", nil }}
	jar := map[string]string{}

	// Before the owner chose, every page leads to the welcome and no button works.
	if code, _, hdr := ask(s, jar, "GET", "/", nil); code != http.StatusSeeOther || hdr.Get("Location") != "/welcome" {
		t.Fatalf("first visit: %d %q", code, hdr.Get("Location"))
	}
	if code, _, _ := ask(s, jar, "GET", "/settings", nil); code != http.StatusSeeOther {
		t.Errorf("settings before the choice: %d", code)
	}
	if code, _, hdr := ask(s, jar, "POST", "/run/doctor", nil); code != http.StatusSeeOther || hdr.Get("Location") != "/welcome" || ran != 0 {
		t.Errorf("a button before the choice: %d, ran %d", code, ran)
	}
	code, page, hdr := ask(s, jar, "GET", "/welcome", nil)
	if code != 200 || !strings.Contains(page, "Use a passkey") || !strings.Contains(page, "Continue without sign-in") ||
		!strings.Contains(hdr.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("welcome: %d", code)
	}
	if code, js, _ := ask(s, jar, "GET", "/auth.js", nil); code != 200 || !strings.Contains(js, "navigator.credentials") ||
		strings.Contains(js, "value.length") { // the dots in a passphrase field must not follow its length
		t.Errorf("script: %d", code)
	}
	if _, page, _ := ask(s, jar, "POST", "/welcome/passphrase", url.Values{"new": {"correct horse"}, "again": {"other"}}); !strings.Contains(page, "not the same") {
		t.Error("two different passphrases were taken")
	}
	if code, _, _ := ask(s, jar, "POST", "/welcome/passphrase", url.Values{"new": {"correct horse"}, "again": {"correct horse"}}); code != http.StatusSeeOther || jar[s.cookie(sessionCookie)] == "" {
		t.Fatalf("setting the passphrase: %d", code)
	}
	// The browser that set it is signed in; the overview has one script, its
	// own, and may load none from anywhere else.
	code, page, hdr = ask(s, jar, "GET", "/", nil)
	if code != 200 || !strings.Contains(page, `href="/settings"`) || hdr.Get("Content-Security-Policy") != livePolicy || strings.Count(page, "<script") != 1 || !strings.Contains(page, `<script src="/live.js"`) {
		t.Fatalf("overview after sign-in: %d", code)
	}
	if code, page, _ := ask(s, jar, "GET", "/settings", nil); code != 200 || !strings.Contains(page, "A passphrase is set.") {
		t.Errorf("settings: %d", code)
	}

	// Another browser with the token and no sign-in gets nothing but the sign-in page.
	other := map[string]string{}
	if code, _, hdr := ask(s, other, "GET", "/", nil); code != http.StatusSeeOther || hdr.Get("Location") != "/signin" {
		t.Errorf("not signed in: %d", code)
	}
	for _, p := range []string{"/run/doctor", "/settings/signin/off", "/settings/share/on", "/welcome/skip", "/welcome/passphrase"} {
		if code, _, hdr := ask(s, other, "POST", p, url.Values{"sure": {"yes"}, "confirm": {"yes"}, "new": {"hijack1"}, "again": {"hijack1"}}); code != http.StatusSeeOther || hdr.Get("Location") != "/signin" || ran != 0 {
			t.Errorf("%s without sign-in: %d, ran %d", p, code, ran)
		}
	}
	// A page that had to leave its port says so where the passphrase is asked.
	if _, page, _ := ask(s, other, "GET", "/signin", nil); strings.Contains(page, "new address") {
		t.Error("the page did not move, and says it did")
	}
	s.Left = 50123
	if _, page, _ := ask(s, other, "GET", "/signin", nil); !strings.Contains(page, "This page has a new address: "+host) || !strings.Contains(page, "localhost:50123") {
		t.Error("the page moved and does not say so")
	}
	s.Left = 0
	if _, page, _ := ask(s, other, "GET", "/signin", nil); !strings.Contains(page, "With your passphrase") {
		t.Error("the sign-in page after a refused button")
	}
	if _, page, _ := ask(s, other, "POST", "/signin/passphrase", url.Values{"pass": {"wrong"}}); !strings.Contains(page, "That did not match.") || other[s.cookie(sessionCookie)] != "" {
		t.Error("a wrong passphrase")
	}
	if code, _, _ := ask(s, other, "POST", "/signin/passphrase", url.Values{"pass": {"correct horse"}}); code != http.StatusSeeOther || other[s.cookie(sessionCookie)] == "" {
		t.Fatalf("the right passphrase: %d", code)
	}
	// A signed-in page loads again by itself just after the idle time.
	if code, _, hdr := ask(s, other, "GET", "/", nil); code != 200 || hdr.Get("Refresh") != "1805;url=/" {
		t.Errorf("signed in: %d, Refresh %q", code, hdr.Get("Refresh"))
	}
	// Half an hour without a request ends the sign-in: that reload, and a
	// button pressed on the old page, both lead to the sign-in page.
	now = now.Add(31 * time.Minute)
	if code, _, hdr := ask(s, other, "GET", "/", nil); code != http.StatusSeeOther || hdr.Get("Location") != "/signin" {
		t.Errorf("after the idle time: %d", code)
	}
	if code, _, hdr := ask(s, other, "POST", "/run/doctor", nil); code != http.StatusSeeOther || hdr.Get("Location") != "/signin" || ran != 0 {
		t.Errorf("a button after the idle time: %d, ran %d", code, ran)
	}
	ask(s, other, "POST", "/signin/passphrase", url.Values{"pass": {"correct horse"}})
	if code, _, _ := ask(s, other, "POST", "/signout", nil); code != http.StatusSeeOther || other[s.cookie(sessionCookie)] != "" {
		t.Errorf("sign out: %d", code)
	}
	if code, _, _ := ask(s, other, "GET", "/", nil); code != http.StatusSeeOther {
		t.Error("signed out, still in")
	}
	// A request from another site is refused before anything else.
	r := httptest.NewRequest("POST", "http://"+host+keyPath(s, "/signin/passphrase"), strings.NewReader("pass=correct+horse"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://evil.example")
	r.AddCookie(&http.Cookie{Name: s.cookie(cookieName), Value: s.pass()})
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("foreign origin: %d", w.Code)
	}
}

func TestPasskeySignIn(t *testing.T) {
	s := &Server{Env: t.TempDir(), Data: t.TempDir(), Token: "tok", Host: host}
	jar := map[string]string{}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	id := []byte("credential-1")
	b64 := base64.RawURLEncoding.EncodeToString
	rp := sha256.Sum256([]byte("127.0.0.1"))
	authData := func(count uint32, attested bool) []byte {
		b := append(append([]byte(nil), rp[:]...), 0x05)
		if attested {
			b[32] |= 0x40
		}
		b = binary.BigEndian.AppendUint32(b, count)
		if attested {
			b = append(b, make([]byte, 16)...)
			b = binary.BigEndian.AppendUint16(b, uint16(len(id)))
			b = append(b, id...)
		}
		return b
	}
	client := func(typ, ch string) []byte {
		b, _ := json.Marshal(map[string]any{"type": typ, "challenge": ch, "origin": "http://" + host})
		return b
	}
	challenge := func(jar map[string]string, path string) string {
		_, page, _ := ask(s, jar, "GET", path, nil)
		m := challengeRe.FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("%s has no challenge", path)
		}
		return m[1]
	}

	ch := challenge(jar, "/welcome")
	form := url.Values{"challenge": {ch}, "name": {"test key"}, "pk_id": {b64(id)}, "pk_client": {b64(client("webauthn.create", ch))}, "pk_auth": {b64(authData(0, true))}, "pk_key": {b64(spki)}}
	if code, page, _ := ask(s, jar, "POST", "/welcome/passkey", form); code != http.StatusSeeOther {
		t.Fatalf("registering: %d %s", code, page)
	}

	other := map[string]string{}
	answer := func(ch string, count uint32) url.Values {
		cd, ad := client("webauthn.get", ch), authData(count, false)
		h := sha256.Sum256(cd)
		sum := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
		sig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
		return url.Values{"challenge": {ch}, "pk_id": {b64(id)}, "pk_client": {b64(cd)}, "pk_auth": {b64(ad)}, "pk_sig": {b64(sig)}}
	}
	// A challenge this page never handed out is not accepted.
	if code, _, _ := ask(s, other, "POST", "/signin/passkey", answer("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 1)); code == http.StatusSeeOther {
		t.Fatal("signed in with a made-up challenge")
	}
	ch = challenge(other, "/signin")
	good := answer(ch, 1)
	if code, page, _ := ask(s, other, "POST", "/signin/passkey", good); code != http.StatusSeeOther || other[s.cookie(sessionCookie)] == "" {
		t.Fatalf("passkey sign-in: %d %s", code, page)
	}
	// The same answer a second time is refused: a challenge is used once.
	third := map[string]string{}
	if code, _, _ := ask(s, third, "POST", "/signin/passkey", good); code == http.StatusSeeOther {
		t.Error("an answer was accepted twice")
	}
}

func TestSharingSwitch(t *testing.T) {
	env := t.TempDir()
	tpl, err := os.ReadFile(filepath.Join(testutil.Root(), "templates", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	charterPath := filepath.Join(env, "CHARTER.md")
	os.WriteFile(charterPath, tpl, 0o640)
	var ran [][]string
	s := &Server{Env: env, Data: t.TempDir(), Token: "tok", Host: host,
		Run: func(_ context.Context, args []string) (string, error) {
			ran = append(ran, args)
			return "shared: 1 decisions", nil
		},
		PoolBundle: func(id *pool.Identity) (*pool.Bundle, []pool.Kept, error) {
			return &pool.Bundle{Member: id.Name, Decisions: []pool.Shared{{Kind: "kernel/secureboot", Verdict: "expected", Title: "Secure Boot is off on <host>"}}}, nil, nil
		}}
	noSignin(s)
	jar := map[string]string{}
	on := func() bool {
		c, err := charter.Load(charterPath)
		if err != nil {
			t.Fatal(err)
		}
		return c.Rules.ShareDecisions == "pool"
	}

	// Connect: only a name and an address of the allowed forms reach the command.
	for _, bad := range []url.Values{
		{"name": {"Ann!"}, "url": {"https://example.com/g/pool.git"}},
		{"name": {"ann"}, "url": {"ext::sh -c id"}},
		{"name": {"ann"}, "url": {"--upload-pack=x"}},
		{"name": {"ann"}, "url": {"/tmp/repo"}},
		{"name": {"ann"}, "url": {"https://example.com/g/pool.git; rm"}},
	} {
		if _, page, _ := ask(s, jar, "POST", "/settings/share/join", bad); len(ran) != 0 || !strings.Contains(page, "msg failed") {
			t.Fatalf("%v reached a command: %v", bad, ran)
		}
	}
	ask(s, jar, "POST", "/settings/share/join", url.Values{"name": {"ann"}, "url": {"https://example.com/g/pool.git"}})
	want := []string{"pool", "join", "-env", env, "-name", "ann", "-url", "https://example.com/g/pool.git"}
	if len(ran) != 1 || strings.Join(ran[0], "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("join ran %v", ran)
	}
	ran = nil

	// Not a member yet: the switch does nothing.
	if _, page, _ := ask(s, jar, "POST", "/settings/share/on", url.Values{"confirm": {"yes"}}); on() || !strings.Contains(page, "connect to a group first") {
		t.Fatal("sharing switched on without a group")
	}
	if _, err := pool.Init(env, "ann"); err != nil {
		t.Fatal(err)
	}
	shared := t.TempDir()
	os.MkdirAll(filepath.Join(shared, ".git"), 0o750)
	pool.SetRepo(env, shared)

	// Ticking the box shows what would be shared and changes nothing yet.
	_, page, _ := ask(s, jar, "POST", "/settings/share/set", url.Values{"on": {"yes"}})
	if on() || len(ran) != 0 || !strings.Contains(page, "Yes, share this") || !strings.Contains(page, "Secure Boot is off on &lt;host&gt;") {
		t.Fatal("the first press must only show the list")
	}
	if _, _, _ = ask(s, jar, "POST", "/settings/share/on", nil); on() {
		t.Fatal("switched on without the confirmation")
	}
	before, _ := os.ReadFile(charterPath)
	_, page, _ = ask(s, jar, "POST", "/settings/share/on", url.Values{"confirm": {"yes"}})
	if !on() || !strings.Contains(page, "Sharing is on.") {
		t.Fatalf("the second press must switch it on")
	}
	if len(ran) != 1 || strings.Join(ran[0], " ") != "pool sync -git -env "+env {
		t.Fatalf("ran %v", ran)
	}
	// Only the one row differs.
	after, _ := os.ReadFile(charterPath)
	var diff []string
	bl := strings.Split(string(before), "\n")
	for _, l := range strings.Split(string(after), "\n") {
		if len(bl) > 0 && bl[0] == l {
			bl = bl[1:]
		} else {
			diff = append(diff, strings.TrimSpace(l))
		}
	}
	if len(bl) != 0 || len(diff) != 1 || diff[0] != "| share_decisions | pool |" {
		t.Errorf("charter changed by %q, left %d", diff, len(bl))
	}
	if _, page, _ := ask(s, jar, "GET", "/settings", nil); !strings.Contains(page, `name="on" value="yes" checked`) || !strings.Contains(page, pool.Code(mustID(t, env).Public)) {
		t.Error("settings must show the box ticked and the member's own code")
	}
	// Unticking switches it off at once.
	if ask(s, jar, "POST", "/settings/share/set", nil); on() {
		t.Error("unticking must switch sharing off")
	}
	if log, _ := os.ReadFile(filepath.Join(env, charter.ChangesLog)); strings.Count(string(log), "\n") != 2 {
		t.Errorf("log: %q", log)
	}
}

// The Messages section: an address is made, the switch writes the one row
// notifications, and the test goes to the address made and nowhere else.
func TestSettingsMessages(t *testing.T) {
	env := t.TempDir()
	tpl, err := os.ReadFile(filepath.Join(testutil.Root(), "templates", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	charterPath := filepath.Join(env, "CHARTER.md")
	os.WriteFile(charterPath, tpl, 0o640)
	var posted []string
	s := &Server{Env: env, Data: t.TempDir(), Token: "tok", Host: host,
		Run: func(context.Context, []string) (string, error) { t.Error("a command ran"); return "", nil },
		NotifyClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			posted = append(posted, r.Method+" "+r.URL.String()+" "+r.Header.Get("Title"))
			return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}}, nil
		})}}
	noSignin(s)
	jar := map[string]string{}
	on := func() bool {
		c, err := charter.Load(charterPath)
		if err != nil {
			t.Fatal(err)
		}
		return c.Rules.Notifications == "urgent"
	}
	if _, page, _ := ask(s, jar, "POST", "/settings/notify/on", nil); on() || !strings.Contains(page, "make an address first") {
		t.Fatal("switched on without an address")
	}
	for _, bad := range []url.Values{{"server": {"http://ntfy.example"}}, {"server": {"https://ntfy.example/mine"}}, {"label": {"My Desk"}}} {
		if _, page, _ := ask(s, jar, "POST", "/settings/notify/setup", bad); !strings.Contains(page, "msg failed") {
			t.Fatalf("%v was taken", bad)
		}
	}
	_, page, _ := ask(s, jar, "POST", "/settings/notify/setup", url.Values{"label": {"desk"}})
	to, ok := notify.Load(env)
	_, topic, split := notify.Parts(to.URL)
	// Three codes: the two apps and the topic. None for the phone view, which does not run.
	if strings.Count(page, "<figure") != 3 || !strings.Contains(page, "Code that subscribes the ntfy app") || strings.Contains(page, "Code for the link of the overview") {
		t.Errorf("codes on the page: %d", strings.Count(page, "<figure"))
	}
	if !ok || !split || to.Label != "desk" || !strings.HasPrefix(to.URL, notify.DefaultServer+"/") || !strings.Contains(page, topic) || on() || len(posted) != 0 {
		t.Fatalf("setup: %+v %v, on %v, posted %v", to, ok, on(), posted)
	}
	if _, page, _ := ask(s, jar, "POST", "/settings/notify/test", nil); len(posted) != 0 || !strings.Contains(page, "msg failed") {
		t.Fatal("a test was sent while messages are off")
	}
	before, _ := os.ReadFile(charterPath)
	if _, page, _ := ask(s, jar, "POST", "/settings/notify/on", nil); !on() || !strings.Contains(page, "a test was sent") {
		t.Fatal("the switch did not switch messages on")
	}
	if len(posted) != 1 || posted[0] != "POST "+to.URL+" whitehat test" {
		t.Fatalf("posted %v", posted)
	}
	after, _ := os.ReadFile(charterPath)
	if len(after) <= len(before) || strings.Count(string(after), "\n| notifications | urgent |") != 1 {
		t.Error("the charter does not hold the one new row")
	}
	if ask(s, jar, "POST", "/settings/notify/off", nil); on() {
		t.Error("the switch did not switch messages off")
	}
	if _, ok := notify.Load(env); !ok {
		t.Error("switching off forgot the address")
	}
	ask(s, jar, "POST", "/settings/notify/on", nil)
	ask(s, jar, "POST", "/settings/notify/forget", nil)
	if _, ok := notify.Load(env); ok || on() {
		t.Error("forgetting left the address or the rule")
	}
	if code, _, _ := ask(s, jar, "POST", "/settings/notify/other", nil); code != http.StatusNotFound {
		t.Errorf("an unknown button answered %d", code)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mustID(t *testing.T, env string) *pool.Identity {
	id, err := pool.LoadIdentity(env)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
