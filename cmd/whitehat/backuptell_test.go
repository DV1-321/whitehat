package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/notify"
	"whitehat/internal/testutil"
)

// One phone message for each time the backups stop, not one every round.
func TestTellBackupsOncePerStop(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = append(got, r.Header.Get("Title")+": "+string(body))
	}))
	defer srv.Close()
	env := t.TempDir()
	path := filepath.Join(env, "CHARTER.md")
	text, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := charter.SetNotifications(path, true, "a test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := notify.Set(env, notify.To{URL: srv.URL + "/topic", Label: "desk"}); err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	open := func(assess.Finding) string { return "" }
	stale := func(newest, days string) []assess.Finding {
		return []assess.Finding{{Key: "backup/hostq/stale", Host: "hostq", Facts: map[string]string{"newest": newest, "days": days}},
			{Key: "backup/there/stale", Host: "there", Facts: map[string]string{"newest": "2026-11-01", "days": "47"}}}
	}

	if s, ok := tellBackupsOf(ctx, env, "hostq", stale("2026-12-08", "10"), open, now); !ok || s.ID != "told" || len(got) != 1 ||
		!strings.Contains(got[0], "backups stopped") || !strings.Contains(got[0], "10 day(s) old") || strings.Contains(got[0], "hostq") {
		t.Fatalf("first: %+v %v", s, got)
	}
	// The same stop, a round later: nothing more.
	if _, ok := tellBackupsOf(ctx, env, "hostq", stale("2026-12-08", "11"), open, now.Add(time.Hour)); ok || len(got) != 1 {
		t.Fatalf("again: %v", got)
	}
	// The owner said they expect it: no word, and the record is let go.
	expected := func(assess.Finding) string { return "you said you expect this" }
	if _, ok := tellBackupsOf(ctx, env, "hostq", stale("2026-12-08", "12"), expected, now.Add(2*time.Hour)); ok || len(got) != 1 {
		t.Fatalf("expected: %v", got)
	}
	// They ran again and stopped again: told again.
	if _, ok := tellBackupsOf(ctx, env, "hostq", stale("2026-12-15", "9"), open, now.Add(9*24*time.Hour)); !ok || len(got) != 2 {
		t.Fatalf("stopped again: %v", got)
	}
	// Never finished one: that finding says so; there is no stop to tell.
	if _, ok := tellBackupsOf(ctx, t.TempDir(), "hostq", stale("", "0"), open, now); ok || len(got) != 2 {
		t.Fatalf("never: %v", got)
	}
}
