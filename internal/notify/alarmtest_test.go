package notify

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The alarm test sends its code and asks the topic, once, whether the code got
// there. Only that exact text counts; nothing else of the answer is used.
func TestAlarmTestReadBack(t *testing.T) {
	var posted, query string
	held := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			posted = string(b)
			held = `{"id":"a","event":"message","topic":"topic","message":` + quote(posted) + "}\n"
		case http.MethodGet:
			query = r.URL.Path + "?" + r.URL.RawQuery
			io.WriteString(w, `{"id":"o","event":"open"}`+"\n"+`{"id":"x","event":"message","message":"Test code: 000000000000. something else"}`+"\n"+held)
		}
	}))
	defer srv.Close()
	env := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	if err := Set(env, To{URL: srv.URL + "/topic", Label: "desk"}); err != nil {
		t.Fatal(err)
	}
	code := "0a1b2c3d4e5f"
	if ok, err := Delivered(context.Background(), env, code, now, nil); ok || err != nil {
		t.Fatalf("found before it was sent: %v %v", ok, err)
	}
	if err := SendTest(context.Background(), env, code, now, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(posted, "weekly alarm test") || !strings.Contains(posted, "Test code: 0a1b2c3d4e5f.") || !strings.Contains(posted, "desk") {
		t.Errorf("sent %q", posted)
	}
	ok, err := Delivered(context.Background(), env, code, now.Add(-time.Minute), nil)
	if !ok || err != nil {
		t.Fatalf("not found: %v %v", ok, err)
	}
	if query != "/topic/json?poll=1&since="+fmt.Sprint(now.Add(-time.Minute).Unix()) {
		t.Errorf("asked %q", query)
	}
	// Another code is not this one, and a code of another form is refused.
	if ok, _ := Delivered(context.Background(), env, "ffffffffffff", now, nil); ok {
		t.Error("another code counted")
	}
	for _, bad := range []string{"", "0A1B2C3D4E5F", "0a1b2c3d4e5", "0a1b2c3d4e5f0", "Test code: x"} {
		if err := SendTest(context.Background(), env, bad, now, nil); err == nil {
			t.Errorf("code %q was sent", bad)
		}
		if _, err := Delivered(context.Background(), env, bad, now, nil); err == nil {
			t.Errorf("code %q was looked for", bad)
		}
	}
	// An address that is not server/topic cannot be asked.
	if err := Set(env, To{URL: srv.URL + "/a/b"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Delivered(context.Background(), env, code, now, nil); err != ErrNotCheckable {
		t.Errorf("not an ntfy topic: %v", err)
	}
	for _, k := range []string{AlarmTest, Backups} {
		if _, text, ok := Message(k, 4, "desk"); !ok || !strings.Contains(text, "desk") {
			t.Errorf("%s: %q", k, text)
		}
	}
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}
