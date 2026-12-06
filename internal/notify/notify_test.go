package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidURL(t *testing.T) {
	good := []string{"https://ntfy.example/topic", "http://localhost:8080/t", "http://127.0.0.1/t"}
	bad := []string{"", "ntfy.example/topic", "http://ntfy.example/topic", "https://user:pw@ntfy.example/t", "file:///c:/x", "https://a b/t", "https://", "http://10.0.0.5/t"}
	for _, s := range good {
		if err := ValidURL(s); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
	}
	for _, s := range bad {
		if ValidURL(s) == nil {
			t.Errorf("%q was taken", s)
		}
	}
}

func TestNewAddress(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		a, err := NewAddress("")
		if err != nil || ValidURL(a) != nil {
			t.Fatal(a, err)
		}
		server, topic, ok := Parts(a)
		if !ok || server != DefaultServer || len(topic) != 23 || strings.Count(topic, "-") != 3 || strings.ContainsAny(topic, "01lio") || seen[topic] {
			t.Fatalf("address %q: %q %q %v", a, server, topic, ok)
		}
		seen[topic] = true
	}
	if a, err := NewAddress("https://ntfy.example/"); err != nil || !strings.HasPrefix(a, "https://ntfy.example/") {
		t.Errorf("own server: %q %v", a, err)
	}
	for _, bad := range []string{"http://ntfy.example", "https://ntfy.example/topic", "https://u:p@ntfy.example", "https://ntfy.example?x=1", "ntfy.example"} {
		if a, err := NewAddress(bad); err == nil {
			t.Errorf("%q gave %q", bad, a)
		}
	}
	if _, _, ok := Parts("https://ntfy.example/a/b"); ok {
		t.Error("an address with a longer path was split")
	}
}

func TestMessageHoldsOnlyFixedWordsCountAndLabel(t *testing.T) {
	for _, k := range []string{Urgent, Attack, Cut, Seal, Off, Test} {
		title, text, ok := Message(k, 3, "desk")
		if !ok || title == "" || !strings.Contains(text, "desk") {
			t.Errorf("%s: %q %q %v", k, title, text, ok)
		}
		if _, text, _ := Message(k, 3, ""); !strings.Contains(text, "a computer") {
			t.Errorf("%s without a label: %q", k, text)
		}
	}
	if _, _, ok := Message("other", 1, ""); ok {
		t.Error("an unknown kind got words")
	}
}

func TestSend(t *testing.T) {
	var gotTitle, gotBody string
	status := 200
	elsewhere := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			elsewhere++
			return
		}
		b, _ := io.ReadAll(r.Body)
		gotTitle, gotBody = r.Header.Get("Title"), string(b)
		if status == 302 {
			http.Redirect(w, r, "/moved", status)
			return
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	env := t.TempDir()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	if err := Send(context.Background(), env, Urgent, 2, now, nil); err == nil {
		t.Fatal("sent without an address")
	}
	if err := Set(env, To{URL: srv.URL + "/topic", Label: "Desk"}); err == nil {
		t.Fatal("a label with a capital was taken")
	}
	if err := Set(env, To{URL: srv.URL + "/topic", Label: "desk"}); err != nil {
		t.Fatal(err)
	}
	if err := Send(context.Background(), env, Urgent, 2, now, nil); err != nil {
		t.Fatal(err)
	}
	if gotTitle != "whitehat needs you" || !strings.Contains(gotBody, "2 urgent") || !strings.Contains(gotBody, "desk") {
		t.Errorf("sent %q %q", gotTitle, gotBody)
	}
	if l, ok := LastSent(env); !ok || !l.OK || l.Kind != Urgent || !l.At.Equal(now) {
		t.Errorf("last: %+v %v", l, ok)
	}

	status = 500
	if err := Send(context.Background(), env, Test, 0, now, nil); err == nil {
		t.Error("status 500 counted as sent")
	}
	if l, _ := LastSent(env); l.OK || strings.Contains(l.Note, srv.URL) {
		t.Errorf("last after a failure: %+v", l)
	}

	status = 302
	if err := Send(context.Background(), env, Test, 0, now, nil); err == nil {
		t.Error("a redirect counted as sent")
	}
	if elsewhere != 0 {
		t.Error("the message was followed to another place")
	}

	if err := Clear(env); err != nil {
		t.Fatal(err)
	}
	if _, ok := Load(env); ok {
		t.Error("the address is still there after Clear")
	}
}

// The anchor of the evidence record is the one more thing a message may
// carry, and only in its exact form.
func TestSendAnchored(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	}))
	defer srv.Close()
	env := t.TempDir()
	if err := Set(env, To{URL: srv.URL + "/topic"}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	if err := SendAnchored(context.Background(), env, Attack, 0, "0123456789abcdef", now, nil); err != nil || !strings.Contains(got, "Evidence anchor: 0123456789abcdef.") {
		t.Errorf("anchored: %v %q", err, got)
	}
	for _, bad := range []string{"", "0123456789ABCDEF", "0123456789abcde", "0123456789abcdef0", "see http://x.example"} {
		if err := SendAnchored(context.Background(), env, Attack, 0, bad, now, nil); err != nil || strings.Contains(got, "anchor") {
			t.Errorf("anchor %q went into the message: %v %q", bad, err, got)
		}
	}
}
