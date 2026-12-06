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

	"whitehat/internal/charter"
	"whitehat/internal/notify"
	"whitehat/internal/seal"
	"whitehat/internal/testutil"
)

// Phone messages are not under the seal, so switching them off does not break
// it. The owner gets one message that says so, on the word of the seal.
func TestPhoneMessagesSwitchedOffIsToldOnce(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		got = append(got, r.Header.Get("Title"))
	}))
	defer srv.Close()
	pins := seal.PinDir
	seal.PinDir = t.TempDir()
	defer func() { seal.PinDir = pins }()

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
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if _, err := seal.Make(env, "a long enough passphrase", true, now); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	watch := func() { sealWatch(ctx, env, false) }

	watch()
	if len(got) != 0 {
		t.Fatalf("a message while nothing was switched: %v", got)
	}
	if err := charter.SetNotifications(path, false, "a test", now); err != nil {
		t.Fatal(err)
	}
	watch()
	watch()
	if len(got) != 1 || !strings.Contains(got[0], "switched off") {
		t.Fatalf("switched off: want one message about it, got %v", got)
	}
	if err := charter.SetNotifications(path, true, "a test", now); err != nil {
		t.Fatal(err)
	}
	watch()
	if err := charter.SetNotifications(path, false, "a test", now); err != nil {
		t.Fatal(err)
	}
	watch()
	if len(got) != 2 {
		t.Fatalf("switched on and off again: want a second message, got %v", got)
	}
	// Sealed with messages off: the owner's own word, so nothing is sent.
	if _, err := seal.Make(env, "a long enough passphrase", false, now); err != nil {
		t.Fatal(err)
	}
	watch()
	if len(got) != 2 {
		t.Fatalf("sealed with messages off: %v", got)
	}
}
