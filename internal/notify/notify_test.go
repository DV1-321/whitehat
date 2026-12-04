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

func TestMessageHoldsOnlyFixedWordsCountAndLabel(t *testing.T) {
	for _, k := range []string{Urgent, Attack, Cut, Test} {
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
