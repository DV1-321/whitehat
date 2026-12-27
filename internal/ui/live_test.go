package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"whitehat/internal/progress"
)

// The page's script asks /live. It is told when the page it shows is out of
// date, is given the bar of a running fix as the page would draw it, and does
// not keep a sign-in alive by itself.
func TestLive(t *testing.T) {
	now := time.Date(2026, 12, 23, 16, 0, 0, 0, time.UTC)
	s := &Server{Env: t.TempDir(), Data: "D", Token: "tok", Host: host, Now: func() time.Time { return now }}
	jar := map[string]string{}
	if code, _, _ := ask(s, jar, "POST", "/welcome/passphrase", url.Values{"new": {"correct horse"}, "again": {"correct horse"}}); code != http.StatusSeeOther {
		t.Fatalf("setting the passphrase: %d", code)
	}
	live := func() (stamp, card string) {
		t.Helper()
		code, body, hdr := ask(s, jar, "GET", "/live", nil)
		if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") {
			t.Fatalf("/live: %d %s", code, hdr.Get("Content-Type"))
		}
		var v struct{ Stamp, Card string }
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatal(err)
		}
		return v.Stamp, v.Card
	}
	inPage := func() string {
		t.Helper()
		_, page, _ := ask(s, jar, "GET", "/", nil)
		m := regexp.MustCompile(`data-stamp="([0-9a-f]+)"`).FindStringSubmatch(page)
		if m == nil {
			t.Fatal("the page carries no stamp")
		}
		return m[1]
	}
	if code, body, hdr := ask(s, jar, "GET", "/live.js", nil); code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/javascript") || !strings.Contains(body, "data-stamp") {
		t.Fatalf("/live.js: %d", code)
	}

	// At rest the page and /live agree, and there is no bar.
	rest := inPage()
	if stamp, card := live(); stamp != rest || card != "" {
		t.Fatalf("at rest: stamp %q, page %q, card %q", stamp, rest, card)
	}

	// A fix begins, whoever started it: the page is out of date.
	n := progress.Note{Title: "odd <service>", Host: "pc", Key: "k", Steps: []string{progress.Fix, progress.Check}, Started: now, Since: now, Updated: now, Doing: "Fixing."}
	if err := progress.Save(s.Env, n); err != nil {
		t.Fatal(err)
	}
	stamp, card := live()
	if stamp == rest {
		t.Fatal("a fix began and the stamp did not change")
	}
	if stamp != inPage() {
		t.Error("the page loaded anew does not carry the stamp of the moment")
	}
	if !strings.Contains(card, `<div id="fixing"`) || !strings.Contains(card, `data-running="1"`) || !strings.Contains(card, "odd &lt;service&gt;") || !strings.Contains(card, "Step 1 of 2") {
		t.Errorf("the card: %s", card)
	}
	// While it runs the bar moves and the stamp stands: nothing loads anew.
	first := card
	now = now.Add(20 * time.Second)
	if again, card := live(); again != stamp || card == first {
		t.Errorf("twenty seconds on: stamp changed %v, card the same %v", again != stamp, card == first)
	}
	// It ends: out of date again, and the card's button carries the page's key.
	n.Ended, n.Outcome, n.Result = now, progress.Fixed, "The problem is gone."
	if err := progress.Save(s.Env, n); err != nil {
		t.Fatal(err)
	}
	ended, card := live()
	if ended == stamp || !strings.Contains(card, `action="/run/progress-close"`) || strings.Contains(card, `data-running`) {
		t.Errorf("ended: stamp changed %v, card %s", ended != stamp, card)
	}
	// As sent, before the test's helper takes the key out again.
	r := httptest.NewRequest("GET", "http://"+host+keyPath(s, "/live"), nil)
	r.AddCookie(&http.Cookie{Name: s.cookie(cookieName), Value: s.pass()})
	for k, v := range jar {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var sent struct{ Card string }
	if err := json.Unmarshal(w.Body.Bytes(), &sent); err != nil || !strings.Contains(sent.Card, `action="`+s.pre()+`/run/progress-close"`) {
		t.Errorf("the card's button lacks the page's key: %v %s", err, sent.Card)
	}

	// The script's questions are not the person: with no fix running the
	// sign-in ends after its half hour all the same, and /live then says so.
	for i := 0; i < 8; i++ {
		now = now.Add(5 * time.Minute)
		if i < 5 {
			live()
		}
	}
	if code, _, _ := ask(s, jar, "GET", "/live", nil); code != http.StatusUnauthorized {
		t.Errorf("after 40 minutes of questions only: %d", code)
	}
	// While a fix is at work they do keep it, for the page is being watched.
	// A fix that broke off without a word does so for an hour and no longer.
	if code, _, _ := ask(s, jar, "POST", "/signin/passphrase", url.Values{"pass": {"correct horse"}}); code != http.StatusSeeOther {
		t.Fatalf("signing in again: %d", code)
	}
	n.Started, n.Since, n.Updated, n.Ended, n.Outcome = now, now, now, time.Time{}, ""
	if err := progress.Save(s.Env, n); err != nil {
		t.Fatal(err)
	}
	began := now
	for now.Sub(began) < 55*time.Minute {
		now = now.Add(5 * time.Minute)
		live()
	}
	lasted := time.Duration(0)
	for lasted == 0 && now.Sub(began) < 4*time.Hour {
		now = now.Add(5 * time.Minute)
		if code, _, _ := ask(s, jar, "GET", "/live", nil); code == http.StatusUnauthorized {
			lasted = now.Sub(began)
		}
	}
	if lasted < progress.Quiet || lasted > progress.Quiet+sessionIdle+5*time.Minute {
		t.Errorf("a fix that went silent kept the page signed in for %v", lasted)
	}
	// Without the page's cookies there is nothing to ask at all.
	if code, _, _ := ask(s, map[string]string{}, "GET", "/live", nil); code == 200 {
		t.Error("/live answered a stranger")
	}
}
