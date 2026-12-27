package ui

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/auth"
)

// Sign-in for the page (see internal/auth for what it is and is not).
//
// The session's token still comes first: without it no page is served, this
// one included. On top of it, when the owner set a passphrase or a passkey,
// every page and every button needs a signed-in browser. A sign-in is kept in
// this program's memory only: it ends when the page stops, after half an hour
// without a request, or after twelve hours.

const (
	sessionCookie = "whitehat_session"
	sessionIdle   = 30 * time.Minute
	sessionMax    = 12 * time.Hour
	challengeLife = 5 * time.Minute

	// scriptPolicy is for the pages that load /auth.js. The overview has
	// its own policy and script (live.go); every other page has no script.
	scriptPolicy = "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

type session struct{ seen, start time.Time }

func (s *Server) origin() string { return "http://" + s.Host }

func (s *Server) signedIn(r *http.Request) bool { return s.signedInAs(r, true) }

// signedInAs is signedIn; with touch false the request does not count as the
// person being there, so a page left open still signs out after half an hour.
func (s *Server) signedInAs(r *http.Request, touch bool) bool {
	c, err := r.Cookie(s.cookie(sessionCookie))
	if err != nil || c.Value == "" {
		return false
	}
	now := s.now()
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	v, ok := s.sessions[c.Value]
	if !ok {
		return false
	}
	if now.Sub(v.seen) > sessionIdle || now.Sub(v.start) > sessionMax {
		delete(s.sessions, c.Value)
		return false
	}
	if touch {
		v.seen = now
		s.sessions[c.Value] = v
	}
	return true
}

func (s *Server) signIn(w http.ResponseWriter) error {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	id := hex.EncodeToString(b)
	now := s.now()
	s.sessMu.Lock()
	if s.sessions == nil {
		s.sessions = map[string]session{}
	}
	for k, v := range s.sessions { // forget the ones that have ended
		if now.Sub(v.seen) > sessionIdle || now.Sub(v.start) > sessionMax {
			delete(s.sessions, k)
		}
	}
	s.sessions[id] = session{seen: now, start: now}
	s.sessMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: s.cookie(sessionCookie), Value: id, Path: s.pre() + "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	return nil
}

// signOutAll ends every sign-in: after the way to sign in changed.
func (s *Server) signOutAll() {
	s.sessMu.Lock()
	s.sessions = nil
	s.sessMu.Unlock()
}

// challenge hands out a fresh random value for one passkey step.
func (s *Server) challenge() string {
	c, err := auth.NewChallenge()
	if err != nil {
		return ""
	}
	now := s.now()
	s.sessMu.Lock()
	if s.challenges == nil {
		s.challenges = map[string]time.Time{}
	}
	for k, t := range s.challenges {
		if now.After(t) {
			delete(s.challenges, k)
		}
	}
	if len(s.challenges) < 200 {
		s.challenges[c] = now.Add(challengeLife)
	}
	s.sessMu.Unlock()
	return c
}

// spend reports whether c is a challenge this program handed out and nobody
// answered yet, and uses it up.
func (s *Server) spend(c string) bool {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	t, ok := s.challenges[c]
	delete(s.challenges, c)
	return ok && c != "" && !s.now().After(t)
}

// passkeyView is what a page needs to ask the browser for a passkey.
type passkeyView struct {
	Title, Msg            string
	Challenge, RP, User   string
	IDs                   string // the registered credential ids, space separated
	HasPass               bool
	AddAction, PassAction string
	Here, Before          string // the page's address, and the one it had to leave; "": none
}

func (s *Server) passkeyView(st *auth.State, title, msg string) passkeyView {
	var ids []string
	for _, p := range st.Passkeys {
		ids = append(ids, p.ID)
	}
	user := sha256.Sum256([]byte("whitehat owner " + s.Env))
	before := ""
	if s.Left != 0 {
		before = "localhost:" + strconv.Itoa(s.Left)
	}
	return passkeyView{Title: title, Msg: msg, Here: s.Host, Before: before, Challenge: s.challenge(), RP: auth.RPID(s.origin()),
		User: base64.RawURLEncoding.EncodeToString(user[:16]), IDs: strings.Join(ids, " "), HasPass: st.HasPassphrase(),
		AddAction: "/settings/passkey/add#signin", PassAction: "/settings/passphrase#signin"}
}

func (s *Server) render(w http.ResponseWriter, t *template.Template, v any) {
	h := w.Header()
	h.Set("Content-Security-Policy", scriptPolicy)
	h.Set("Content-Type", "text/html; charset=utf-8")
	if err := t.Execute(w, v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func unb64(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) > 8192 {
		return nil
	}
	return b
}

// addPasskey registers the passkey a form carries.
func (s *Server) addPasskey(r *http.Request) error {
	c := r.PostFormValue("challenge")
	if !s.spend(c) {
		return errors.New("that took too long; try again")
	}
	return auth.Register(s.Env, s.origin(), c, r.PostFormValue("name"), unb64(r.PostFormValue("pk_client")), unb64(r.PostFormValue("pk_auth")),
		unb64(r.PostFormValue("pk_id")), unb64(r.PostFormValue("pk_key")), s.now())
}

func newPassphrase(r *http.Request) (string, error) {
	p := r.PostFormValue("new")
	if p != r.PostFormValue("again") {
		return "", errors.New("the two passphrases are not the same")
	}
	return p, nil
}

// gate handles the welcome and sign-in pages and keeps everything else
// closed until the owner has chosen and, where a sign-in is set, signed in.
// It reports whether it answered the request.
func (s *Server) gate(w http.ResponseWriter, r *http.Request) bool {
	path, post := r.URL.Path, r.Method == http.MethodPost
	if r.Method == http.MethodGet && path == "/auth.js" {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write([]byte(authScript))
		return true
	}
	if r.Method == http.MethodGet && path == "/live.js" {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write([]byte(liveScript))
		return true
	}
	st, err := auth.Load(s.Env)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return true
	}
	if r.Method == http.MethodGet && path == "/live" {
		// The page's own question, not the person: it keeps the sign-in alive
		// only while a fix is at work, which is being watched.
		if !st.Decided() || st.Required() && !s.signedInAs(r, s.atWork()) {
			http.Error(w, "sign in", http.StatusUnauthorized)
			return true
		}
		s.live(w)
		return true
	}
	if post {
		limit := int64(8 << 10)
		if strings.HasSuffix(path, "/passkey") || strings.HasSuffix(path, "/passkey/add") {
			limit = 32 << 10 // a passkey's answer is longer than anything typed
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "that was too long", http.StatusBadRequest)
			return true
		}
	}
	// A button pressed after the sign-in ended does nothing and leads to the
	// sign-in page, like any other request: a bare refusal would be a dead
	// end. 303 makes the browser fetch that page with GET.
	closed := func(to string) bool {
		http.Redirect(w, r, to, http.StatusSeeOther)
		return true
	}
	switch {
	case !st.Decided():
		welcome := func(msg string) bool {
			v := s.passkeyView(st, "Welcome", msg)
			v.AddAction, v.PassAction = "/welcome/passkey", "/welcome/passphrase"
			s.render(w, welcomeTmpl, v)
			return true
		}
		done := func(err error) bool {
			if err != nil {
				return welcome(err.Error())
			}
			if err := s.signIn(w); err != nil {
				return welcome(err.Error())
			}
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return true
		}
		switch {
		case !post && path == "/welcome":
			return welcome("")
		case post && path == "/welcome/skip":
			if err := auth.Skip(s.Env); err != nil {
				return welcome(err.Error())
			}
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return true
		case post && path == "/welcome/passphrase":
			p, err := newPassphrase(r)
			if err == nil {
				err = auth.SetPassphrase(s.Env, p)
			}
			return done(err)
		case post && path == "/welcome/passkey":
			return done(s.addPasskey(r))
		}
		return closed("/welcome")
	case st.Required() && !s.signedIn(r):
		page := func(msg string) bool {
			s.render(w, signinTmpl, s.passkeyView(st, "Sign in", msg))
			return true
		}
		done := func(err error) bool {
			var locked *auth.LockedError
			switch {
			case errors.As(err, &locked):
				return page("Too many wrong tries. Try again after " + locked.Until.Local().Format("15:04:05") + ".")
			case err != nil:
				return page("That did not match.")
			}
			if err := s.signIn(w); err != nil {
				return page(err.Error())
			}
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return true
		}
		switch {
		case !post && path == "/signin":
			return page("")
		case post && path == "/signin/passphrase":
			return done(auth.CheckPassphrase(s.Env, r.PostFormValue("pass"), s.now()))
		case post && path == "/signin/passkey":
			c := r.PostFormValue("challenge")
			if !s.spend(c) {
				return page("That took too long; try again.")
			}
			return done(auth.Verify(s.Env, s.origin(), c, unb64(r.PostFormValue("pk_id")), unb64(r.PostFormValue("pk_client")), unb64(r.PostFormValue("pk_auth")), unb64(r.PostFormValue("pk_sig"))))
		}
		return closed("/signin")
	}
	if st.Required() {
		// A page left open goes to the sign-in page by itself once the sign-in
		// has ended, so what it showed does not stay on the screen. Browsers
		// follow this header whether or not the page's script runs.
		w.Header().Set("Refresh", strconv.Itoa(int(sessionIdle/time.Second)+5)+";url=/")
	}
	switch {
	case !post && (path == "/welcome" || path == "/signin"):
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return true
	case post && path == "/signout":
		if c, err := r.Cookie(s.cookie(sessionCookie)); err == nil {
			s.sessMu.Lock()
			delete(s.sessions, c.Value)
			s.sessMu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: s.cookie(sessionCookie), Value: "", Path: s.pre() + "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return true
	case path == "/settings" && !post:
		s.settings(w, r, st, nil)
		return true
	case post && strings.HasPrefix(path, "/settings/"):
		s.settingsPress(w, r, strings.TrimPrefix(path, "/settings/"))
		return true
	}
	return false
}
