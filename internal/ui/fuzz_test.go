package ui

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/auth"
)

// A stranger: somebody who reaches the page but did not sign in, with or
// without the address the owner's browser was opened with. Whatever they send,
// nothing runs, nothing in the environment folder is shown and the sign-in
// stays the owner's.
func FuzzStranger(f *testing.F) {
	const secret = "zz-planted-secret"
	for _, p := range []string{"/", "/signin", "/settings", "/run/doctor", "/signin/passphrase", "/welcome/skip", "/settings/signin/off", "/auth.js", "/fix", "/report", "/../CHARTER.md", "//x", "/find"} {
		f.Add("GET", p, "", true)
		f.Add("POST", p, "sure=yes&confirm=yes&new=hijack1&again=hijack1&pass=x&q=a", true)
		f.Add("POST", p, "pass=x", false)
	}
	env := f.TempDir()
	if err := os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: "+secret+"\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| "+secret+" | windows | high |\n"), 0o640); err != nil {
		f.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	ran := 0
	s := &Server{Env: env, Data: f.TempDir(), Token: "tok", Host: host, Now: func() time.Time { return now },
		Run: func(context.Context, []string) (string, error) { ran++; return "", nil }}
	jar := map[string]string{}
	if code, _, _ := ask(s, jar, "POST", "/welcome/passphrase", url.Values{"new": {"correct horse"}, "again": {"correct horse"}}); code != http.StatusSeeOther {
		f.Fatalf("setting the passphrase: %d", code)
	}
	// The sign-in as kept, apart from the count of wrong tries.
	signin := func() string {
		st, err := auth.Load(env)
		if err != nil {
			return err.Error()
		}
		st.Fails, st.Until = 0, time.Time{}
		b, _ := json.Marshal(st)
		return string(b)
	}
	kept := signin()
	f.Fuzz(func(t *testing.T, method, path, body string, invited bool) {
		now = now.Add(time.Hour) // no wait for wrong passphrases between two tries
		if method == "" || !strings.HasPrefix(path, "/") {
			return
		}
		p, query, _ := strings.Cut(path, "?")
		r := &http.Request{Method: method, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Host: host, RemoteAddr: "127.0.0.1:5",
			Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Origin": {"http://" + host}},
			Body:   io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
		if invited {
			p = s.pre() + p
			r.AddCookie(&http.Cookie{Name: s.cookie(cookieName), Value: s.pass()})
		}
		r.URL = &url.URL{Path: p, RawQuery: query}
		r = r.WithContext(context.Background())
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if ran != 0 {
			ran = 0
			t.Fatalf("%s %q started something", method, path)
		}
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("%s %q showed something of the environment", method, path)
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == s.cookie(sessionCookie) && c.MaxAge >= 0 && !strings.Contains(body, "correct") {
				t.Fatalf("%s %q signed a stranger in", method, path)
			}
		}
		if signin() != kept {
			t.Fatalf("%s %q changed the sign-in", method, path)
		}
	})
}
