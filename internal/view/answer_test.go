package view

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	aHost = "100.101.102.103:47700"
	aLink = "abcdefghijklmnop"
)

func post(s *Server, path, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "http://"+aHost+path, strings.NewReader(body))
	r.RemoteAddr = "100.64.0.7:50000"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://"+aHost)
	if edit != nil {
		edit(r)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestToken(t *testing.T) {
	a, _ := Secret()
	b, _ := Secret()
	x := Token(a, "ports/pc/1", []string{"e1", "e2"})
	if !tokenRe.MatchString(x) || x != Token(a, "ports/pc/1", []string{"e1", "e2"}) {
		t.Fatalf("token %q", x)
	}
	for name, y := range map[string]string{"other key": Token(a, "ports/pc/2", []string{"e1", "e2"}),
		"other evidence": Token(a, "ports/pc/1", []string{"e1", "e3"}), "moved boundary": Token(a, "ports/pc/1", []string{"e1e2"}),
		"other secret": Token(b, "ports/pc/1", []string{"e1", "e2"})} {
		if y == x {
			t.Errorf("%s gives the same token", name)
		}
	}
}

func TestAnswer(t *testing.T) {
	tok := strings.Repeat("ab", 16)
	var got []string
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	renders := 0
	s := &Server{Host: aHost, Link: aLink, Now: func() time.Time { return now },
		Render: func(time.Time) ([]byte, error) { renders++; return []byte("<p>page</p>"), nil },
		Answer: func(q string, yes bool) error {
			if q != tok {
				return ErrGone
			}
			got = append(got, map[bool]string{true: "yes", false: "no"}[yes])
			return nil
		}}
	page := func() {
		r := httptest.NewRequest("GET", "http://"+aHost+"/"+aLink+"/", nil)
		r.RemoteAddr = "100.64.0.7:50000"
		s.Handler().ServeHTTP(httptest.NewRecorder(), r)
	}
	page()
	w := post(s, "/"+aLink+"/answer", "q="+tok+"&a=yes", nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/"+aLink+"/" || len(got) != 1 || got[0] != "yes" {
		t.Fatalf("answer: %d %q %v", w.Code, w.Header().Get("Location"), got)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'self'") || w.Header().Get("Referrer-Policy") != "same-origin" {
		t.Errorf("headers: %v", w.Header())
	}
	if page(); renders != 2 {
		t.Errorf("the page was not written again after an answer: %d", renders)
	}
	// A question that has gone is not an error to the reader, and keeps nothing.
	if w := post(s, "/"+aLink+"/answer", "q="+strings.Repeat("cd", 16)+"&a=no", nil); w.Code != http.StatusSeeOther || len(got) != 1 {
		t.Errorf("gone question: %d %v", w.Code, got)
	}
	bad := map[string]*httptest.ResponseRecorder{
		"wrong link":      post(s, "/abcdefghijklmnoq/answer", "q="+tok+"&a=yes", nil),
		"page path":       post(s, "/"+aLink+"/", "q="+tok+"&a=yes", nil),
		"other path":      post(s, "/"+aLink+"/answer/", "q="+tok+"&a=yes", nil),
		"other verdict":   post(s, "/"+aLink+"/answer", "q="+tok+"&a=maybe", nil),
		"token shape":     post(s, "/"+aLink+"/answer", "q=ports/pc/1&a=yes", nil),
		"extra field":     post(s, "/"+aLink+"/answer", "q="+tok+"&a=yes&note=hello", nil),
		"query string":    post(s, "/"+aLink+"/answer?a=yes", "q="+tok+"&a=yes", nil),
		"too long":        post(s, "/"+aLink+"/answer", "q="+tok+"&a=yes&x="+strings.Repeat("x", 5000), nil),
		"no origin":       post(s, "/"+aLink+"/answer", "q="+tok+"&a=yes", func(r *http.Request) { r.Header.Del("Origin") }),
		"other origin":    post(s, "/"+aLink+"/answer", "q="+tok+"&a=yes", func(r *http.Request) { r.Header.Set("Origin", "http://example.com") }),
		"null origin":     post(s, "/"+aLink+"/answer", "q="+tok+"&a=yes", func(r *http.Request) { r.Header.Set("Origin", "null") }),
		"cross site":      post(s, "/"+aLink+"/answer", "q="+tok+"&a=yes", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }),
		"other host name": post(s, "/"+aLink+"/answer", "q="+tok+"&a=yes", func(r *http.Request) { r.Host = "evil.example:47700" }),
		"not tailnet":     post(s, "/"+aLink+"/answer", "q="+tok+"&a=yes", func(r *http.Request) { r.RemoteAddr = "192.168.1.9:50000" }),
		"json body":       post(s, "/"+aLink+"/answer", "q="+tok+"&a=yes", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }),
	}
	for name, w := range bad {
		if w.Code < 400 {
			t.Errorf("%s: accepted with %d", name, w.Code)
		}
	}
	if len(got) != 1 {
		t.Fatalf("a refused request was kept: %v", got)
	}
	// No more than MaxAnswers in an hour; the next hour has room again.
	s.answers = nil
	for i := 0; i < MaxAnswers; i++ {
		if w := post(s, "/"+aLink+"/answer", "q="+tok+"&a=no", nil); w.Code != http.StatusSeeOther {
			t.Fatalf("answer %d: %d", i, w.Code)
		}
	}
	if w := post(s, "/"+aLink+"/answer", "q="+tok+"&a=no", nil); w.Code != http.StatusTooManyRequests {
		t.Errorf("over the limit: %d", w.Code)
	}
	now = now.Add(61 * time.Minute)
	if w := post(s, "/"+aLink+"/answer", "q="+tok+"&a=no", nil); w.Code != http.StatusSeeOther {
		t.Errorf("after an hour: %d", w.Code)
	}
}

// Without Answer the page stays what it was: every POST is refused.
func TestReadOnlyRefusesPost(t *testing.T) {
	s := &Server{Host: aHost, Link: aLink, Render: func(time.Time) ([]byte, error) { return []byte("x"), nil }}
	w := post(s, "/"+aLink+"/answer", "q="+strings.Repeat("ab", 16)+"&a=yes", nil)
	if w.Code != http.StatusMethodNotAllowed || !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'none'") ||
		w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
}

// The charter is asked on each request: with the row gone the page is
// read-only again without a restart, and with it back the answers return.
func TestAnswersFollowTheCharter(t *testing.T) {
	on, n := false, 0
	s := &Server{Host: aHost, Link: aLink, Render: func(time.Time) ([]byte, error) { return []byte("x"), nil },
		Answer: func(string, bool) error { n++; return nil }, Can: func() bool { return on }}
	body := "q=" + strings.Repeat("ab", 16) + "&a=yes"
	if w := post(s, "/"+aLink+"/answer", body, nil); w.Code != http.StatusMethodNotAllowed || n != 0 ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'none'") {
		t.Fatalf("off: %d %d %v", w.Code, n, w.Header())
	}
	on = true
	if w := post(s, "/"+aLink+"/answer", body, nil); w.Code != http.StatusSeeOther || n != 1 {
		t.Fatalf("on: %d %d", w.Code, n)
	}
	// Someone without the link learns nothing about which mode it is in.
	if w := post(s, "/abcdefghijklmnoq/answer", body, nil); strings.Contains(w.Header().Get("Content-Security-Policy"), "'self'") {
		t.Error("a wrong link was told that answers are on")
	}
}
