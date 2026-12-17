package ui

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"whitehat/internal/progress"
)

// A page may be handed to another program only while nothing is under way.
func TestIdle(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	s := &Server{Env: t.TempDir(), Data: "D", Token: "tok", Host: host, Now: func() time.Time { return now }}
	during := true
	s.Run = func(context.Context, []string) (string, error) { during = s.Idle(); return "", nil }
	if !s.Idle() {
		t.Fatal("a page at rest is not idle")
	}
	if do(t, s, "POST", "/run/assess", nil); during || !s.Idle() {
		t.Errorf("idle during a command: %v, after it: %v", during, s.Idle())
	}
	s.open.Add(1)
	if s.Idle() {
		t.Error("idle while a request is answered")
	}
	s.open.Add(-1)
	if err := progress.Save(s.Env, progress.Note{Title: "x", Host: "pc", Steps: []string{progress.Fix}, Started: now, Updated: now, Doing: "Fixing."}); err != nil {
		t.Fatal(err)
	}
	if s.Idle() {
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
	const reload = `http-equiv="refresh" content="15;url=/`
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
