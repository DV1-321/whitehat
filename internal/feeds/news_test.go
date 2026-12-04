package feeds_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"whitehat/internal/feeds"
)

// fakeNet answers for the two publishers News asks, by host name.
type fakeNet struct {
	etag           string
	kev, kevFull   int // requests to CISA; those answered with the file
	msrc           int
	lastConditions string
}

func (f *fakeNet) RoundTrip(r *http.Request) (*http.Response, error) {
	resp := func(code int, body string, h http.Header) (*http.Response, error) {
		if h == nil {
			h = http.Header{}
		}
		return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	switch r.URL.Host {
	case "www.cisa.gov":
		f.kev++
		f.lastConditions = r.Header.Get("If-None-Match")
		if f.lastConditions == f.etag {
			return resp(http.StatusNotModified, "", nil)
		}
		f.kevFull++
		var b strings.Builder
		b.WriteString(`{"vulnerabilities":[`)
		for i := 0; i < 120; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"cveID":"CVE-2026-%04d","notes":%q}`, i, f.etag)
		}
		b.WriteString("]}")
		return resp(http.StatusOK, b.String(), http.Header{"Etag": {f.etag}})
	case "api.msrc.microsoft.com":
		f.msrc++
		return resp(http.StatusInternalServerError, "", nil)
	}
	return resp(http.StatusNotFound, "", nil)
}

func TestNews(t *testing.T) {
	net := &fakeNet{etag: `"one"`}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	st := feeds.NewStore(t.TempDir())
	st.Client = &http.Client{Transport: net}
	st.Now = func() time.Time { return now }
	ask := func() []string {
		t.Helper()
		changed, _ := st.News(context.Background(), feeds.UpdateOptions{})
		return changed
	}

	// The first time the list is new, and Microsoft cannot be reached: the
	// error says so and nothing else stops.
	changed, err := st.News(context.Background(), feeds.UpdateOptions{})
	if strings.Join(changed, " ") != "kev" || err == nil || !strings.Contains(err.Error(), "msrc") {
		t.Fatalf("first: changed %v, err %v", changed, err)
	}
	if !st.Changed().Equal(now) {
		t.Fatalf("Changed() = %v, want %v", st.Changed(), now)
	}

	// Five minutes later nothing changed: CISA is asked without the file, and
	// Microsoft, which cannot be asked that way, is left alone for an hour.
	first := now
	now = now.Add(5 * time.Minute)
	if got := ask(); len(got) != 0 {
		t.Fatalf("unchanged: %v", got)
	}
	if net.kev != 2 || net.kevFull != 1 || net.lastConditions != `"one"` || net.msrc != 1 {
		t.Fatalf("requests: cisa %d (%d with the file, If-None-Match %q), microsoft %d", net.kev, net.kevFull, net.lastConditions, net.msrc)
	}
	if !st.Changed().Equal(first) {
		t.Fatalf("an unchanged list moved Changed() to %v", st.Changed())
	}

	// The list changes: it is downloaded, and that is when it changed.
	net.etag = `"two"`
	now = now.Add(5 * time.Minute)
	if got := ask(); strings.Join(got, " ") != "kev" || !st.Changed().Equal(now) {
		t.Fatalf("changed: %v, Changed() %v", got, st.Changed())
	}

	// After an hour Microsoft is asked again.
	now = first.Add(61 * time.Minute)
	ask()
	if net.msrc != 2 {
		t.Fatalf("microsoft asked %d times, want 2", net.msrc)
	}
}
