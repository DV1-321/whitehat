package ui

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"whitehat/internal/llm"
)

func ids(t *testing.T, query string) string {
	t.Helper()
	var out []string
	for _, a := range byWords(query) {
		out = append(out, a.ID)
	}
	return strings.Join(out, ",")
}

func TestByWords(t *testing.T) {
	for query, first := range map[string]string{
		"is my firewall on?":             "protect-check",
		"clean up old files":             "trim",
		"I think I was hacked":           "watch-status",
		"hacked, cut the network":        "emergency",
		"what software was installed":    "changes",
		"download the latest advisories": "feeds-status",
		"get back online":                "reconnect",
		"is whitehat set up properly":    "doctor",
		"weekly":                         "weekly",
	} {
		if got := ids(t, query); !strings.HasPrefix(got+",", first+",") {
			t.Errorf("%q: got %q, want %s first", query, got, first)
		}
	}
	if got := ids(t, "the of and"); got != "" {
		t.Errorf("filler words matched %q", got)
	}
	if n := len(byWords("firewall antivirus report network logs charter doctor")); n > maxMatches {
		t.Errorf("%d matches shown", n)
	}
	for id := range words {
		found := false
		for _, a := range actions {
			found = found || a.ID == id
		}
		if !found {
			t.Errorf("search words for a button that does not exist: %s", id)
		}
	}
}

func post(s *Server, q string, change func(*http.Request)) (int, string) {
	noSignin(s)
	r := httptest.NewRequest(http.MethodPost, "http://"+host+keyPath(s, "/find"), strings.NewReader(url.Values{"q": {q}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://"+host)
	r.AddCookie(&http.Cookie{Name: s.cookie(cookieName), Value: s.pass()})
	if change != nil {
		change(r)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w.Code, plain(s, w.Body.String())
}

func TestFind(t *testing.T) {
	ran := 0
	s := &Server{Env: t.TempDir(), Data: "D", Token: "tok", Host: host,
		Run: func(context.Context, []string) (string, error) { ran++; return "", nil }}

	code, page := post(s, `clean up <script>alert(1)</script> old logs`, nil)
	if code != 200 || !strings.Contains(page, `formaction="/run/trim#tools"`) || strings.Contains(page, "<script>") {
		t.Fatalf("word search: %d", code)
	}
	if ran != 0 {
		t.Fatal("searching ran a command")
	}
	if code, _ := post(s, "trim", func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }); code != http.StatusForbidden {
		t.Errorf("foreign origin: %d", code)
	}
	if code, _ := post(s, strings.Repeat("x", 20<<10), nil); code != http.StatusBadRequest {
		t.Errorf("oversized query: %d", code)
	}
	if _, page := post(s, "zzzz", nil); !strings.Contains(page, "No button matches that") {
		t.Error("no message for a query without matches")
	}

	// A model can only order the page's own buttons: ids it invents, hidden
	// confirmation ids and extra text are dropped.
	var asked string
	s.Model = "testmodel"
	s.Suggest = func(_ context.Context, request string, choices []llm.Choice) ([]string, error) {
		asked = request
		for _, c := range choices {
			if c.ID == "emergency-confirm" || c.ID == "protect-fix-confirm" {
				t.Errorf("a confirmation step was offered to the model: %s", c.ID)
			}
		}
		return []string{"emergency-confirm", "format-disk", "watch-status", "doctor"}, nil
	}
	_, page = post(s, "is anything   watching this machine", nil)
	if asked != "is anything watching this machine" {
		t.Errorf("model was asked %q", asked)
	}
	if strings.Contains(page, `formaction="/run/emergency-confirm"`) || strings.Contains(page, "format-disk") ||
		!strings.Contains(page, `formaction="/run/watch-status#tools"`) || !strings.Contains(page, "testmodel") {
		t.Error("model suggestions were not limited to the page's buttons")
	}

	// When the model fails, the word match answers.
	s.Suggest = func(context.Context, string, []llm.Choice) ([]string, error) { return nil, errors.New("down") }
	if _, page := post(s, "old logs", nil); !strings.Contains(page, `formaction="/run/trim#tools"`) || !strings.Contains(page, "did not answer") {
		t.Error("no fallback to the word match")
	}
}
