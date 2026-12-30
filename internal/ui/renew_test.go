package ui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"whitehat/internal/progress"
)

// A page may be handed to another program only while nothing is under way.
func TestIdle(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	s := &Server{Env: t.TempDir(), Data: "D", Token: "tok", Host: host, Now: func() time.Time { return now }}
	during, unasked := true, true
	s.Run = func(context.Context, []string) (string, error) {
		during, unasked = s.Idle(), s.Unasked()
		return "", nil
	}
	if !s.Idle() || !s.Unasked() {
		t.Fatal("a page at rest is not idle")
	}
	if do(t, s, "POST", "/run/assess", nil); during || unasked || !s.Idle() {
		t.Errorf("idle during a command: %v, nobody asked for it: %v, idle after it: %v", during, unasked, s.Idle())
	}
	// Its own work holds it up too, but nobody would miss it.
	if s.updateFeeds(context.Background()); during || !unasked || !s.Idle() {
		t.Errorf("idle while it fetches the threat data: %v, nobody asked for it: %v, idle after it: %v", during, unasked, s.Idle())
	}
	if do(t, s, "POST", "/run/assess", nil); during || unasked {
		t.Errorf("after that, idle during a command: %v, nobody asked for it: %v", during, unasked)
	}
	s.open.Add(1)
	if s.Idle() || s.Unasked() {
		t.Error("idle while a request is answered")
	}
	s.open.Add(-1)
	if err := progress.Save(s.Env, progress.Note{Title: "x", Host: "pc", Steps: []string{progress.Fix}, Started: now, Updated: now, Doing: "Fixing."}); err != nil {
		t.Fatal(err)
	}
	if s.Idle() || s.Unasked() {
		t.Error("idle while a fix runs in a window of its own")
	}
}

// After "Update now" the page loads itself again until the new version has
// taken it over, and no longer than that.
func TestPageWaitsForTheUpdate(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	refused := true
	s := &Server{Env: t.TempDir(), Data: "D", Token: "tok", Host: host, Now: func() time.Time { return now }}
	s.Elevate = func(args []string) error {
		if args[0] != "update" || refused {
			return errors.New("refused")
		}
		return nil
	}
	const reload = `http-equiv="refresh" content="15`
	do(t, s, "POST", "/run/update-now", nil)
	_, page, hdr := do(t, s, "GET", "/", nil)
	if strings.Contains(page, `http-equiv="refresh"`) || hdr.Get("Refresh") != "1800;url=/" {
		t.Errorf("a refused prompt: Refresh %q", hdr.Get("Refresh"))
	}
	refused = false
	if _, page, _ := do(t, s, "POST", "/run/update-now", nil); !strings.Contains(page, reload) || !strings.Contains(page, "goes on with the new version by itself") {
		t.Error("the answer to the press does not say what happens, or does not load again")
	}
	if _, page, hdr := do(t, s, "GET", "/", nil); !strings.Contains(page, reload) || !strings.Contains(page, "An update was started from this page") || hdr.Get("Refresh") != "" {
		t.Error("the overview does not wait for the new version")
	}
	now = now.Add(updateWait)
	if _, page, _ := do(t, s, "GET", "/", nil); strings.Contains(page, reload) {
		t.Error("the page waits for ever")
	}
	// The new version knows nothing of the press.
	now = now.Add(-updateWait)
	next := &Server{Env: s.Env, Data: "D", Token: "tok", Host: host, Now: s.Now}
	if code, page, _ := do(t, next, "GET", "/", nil); code != 200 || strings.Contains(page, reload) {
		t.Errorf("the page of the new version: %d", code)
	}
}

// With a sign-in the page carries a half-hour Refresh header, and a browser
// follows only the first refresh it is given: while a fix runs that header
// must give way to the page's short reload, or the bar stands still.
func TestSignedInPageFollowsTheFix(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	s := &Server{Env: t.TempDir(), Data: "D", Token: "tok", Host: host, Now: func() time.Time { return now }}
	jar := map[string]string{}
	if code, _, _ := ask(s, jar, "POST", "/welcome/passphrase", url.Values{"new": {"correct horse"}, "again": {"correct horse"}}); code != http.StatusSeeOther {
		t.Fatalf("setting the passphrase: %d", code)
	}
	if _, _, hdr := ask(s, jar, "GET", "/", nil); hdr.Get("Refresh") == "" {
		t.Fatal("a signed-in page at rest has no Refresh header")
	}
	if err := progress.Save(s.Env, progress.Note{Title: "x", Host: "pc", Steps: []string{progress.Fix}, Started: now, Updated: now, Doing: "Fixing."}); err != nil {
		t.Fatal(err)
	}
	if _, page, hdr := ask(s, jar, "GET", "/", nil); hdr.Get("Refresh") != "" || !strings.Contains(page, `http-equiv="refresh" content="5"`) {
		t.Errorf("a running fix: Refresh header %q, short reload in the page %v", hdr.Get("Refresh"), strings.Contains(page, `content="5"`))
	}
}
