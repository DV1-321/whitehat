package view

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A fix starts from the page only when the server was given a way to start
// one, and the request carries nothing but a token.
func TestFixFromThePage(t *testing.T) {
	const link, host, phone = "abcdefghijklmnop", "100.101.102.103:47700", "100.99.1.2:50000"
	tok := Token([]byte("secret"), "host/finding", []string{"fix"})
	var fixed, answered []string
	s := &Server{Host: host, Link: link, Now: func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
		Render: func(time.Time) ([]byte, error) { return []byte("<html>overview</html>"), nil },
		Can:    func() bool { return true },
		Answer: func(q string, yes bool) error { answered = append(answered, q); return nil }}
	post := func(body string) int {
		r := httptest.NewRequest("POST", "http://"+host+"/"+link+"/answer", strings.NewReader(body))
		r.Host, r.RemoteAddr = host, phone
		r.Header.Set("Origin", "http://"+host)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if code := post("q=" + tok + "&a=fix"); code != 400 || len(fixed) != 0 {
		t.Fatalf("a fix without a way to start one: %d %v", code, fixed)
	}
	s.Fix = func(q string) error { fixed = append(fixed, q); return nil }
	if code := post("q=" + tok + "&a=fix"); code != 303 || len(fixed) != 1 || fixed[0] != tok {
		t.Fatalf("a fix: %d %v", code, fixed)
	}
	if len(answered) != 0 {
		t.Fatalf("a fix was kept as an answer: %v", answered)
	}
	if code := post("q=" + tok + "&a=fix&key=other"); code != 400 || len(fixed) != 1 {
		t.Fatalf("a request that names more: %d", code)
	}
	s.Fix = func(string) error { return ErrGone }
	if code := post("q=" + tok + "&a=fix"); code != 303 {
		t.Fatalf("a fix that is no longer offered shows the page: %d", code)
	}
}
