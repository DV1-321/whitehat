package ui

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The interval is one of the offered values and nothing else, and survives a
// restart because it is kept in the threat-data folder.
func TestFeedsInterval(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data") // does not exist yet
	s := &Server{Env: t.TempDir(), Data: data, Token: "tok", Host: host,
		Run: func(context.Context, []string) (string, error) {
			t.Error("choosing an interval ran a command")
			return "", nil
		}}

	code, page, _ := do(t, s, "GET", "/", nil)
	if code != 200 || !strings.Contains(page, "Threat data is updated every 5 minutes") {
		t.Fatalf("default interval not shown: %d", code)
	}
	for _, want := range []string{`formaction="/feeds-every/5#feeds" disabled`, `formaction="/feeds-every/10#feeds"`, `formaction="/feeds-every/30#feeds"`, `formaction="/feeds-every/60#feeds"`, `formaction="/feeds-every/1440#feeds"`, ">24 hours<"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// Updating is no longer a button.
	if strings.Contains(page, `action="/run/feeds"`) {
		t.Error("the page still has an update button")
	}
	if code, _, _ := do(t, s, "POST", "/run/feeds", nil); code != http.StatusNotFound {
		t.Errorf("/run/feeds: %d", code)
	}

	if code, page, _ := do(t, s, "POST", "/feeds-every/30", nil); code != 200 || !strings.Contains(page, "Threat data is updated every 30 minutes") {
		t.Errorf("choosing 30 minutes: %d", code)
	}
	again := &Server{Data: data} // a new start reads the same setting
	if again.feedsEvery() != 30 {
		t.Errorf("after a restart: every %d minutes", again.feedsEvery())
	}
	for _, bad := range []string{"7", "0", "-5", "30x", "", "1440/..", "99999999999999999999"} {
		code, page, _ := do(t, s, "POST", "/feeds-every/"+bad, nil)
		if s.feedsEvery() != 30 || (code == 200 && !strings.Contains(page, "was not saved")) {
			t.Errorf("interval %q: code %d, now every %d minutes", bad, code, s.feedsEvery())
		}
	}
	if code, _, _ := do(t, s, "POST", "/feeds-every/10", func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }); code != http.StatusForbidden || s.feedsEvery() != 30 {
		t.Errorf("foreign origin: %d", code)
	}
	if code, _, _ := do(t, s, "GET", "/feeds-every/10", nil); code != http.StatusNotFound || s.feedsEvery() != 30 {
		t.Errorf("GET changed the interval: %d", code)
	}
	// A setting file someone edited to another value falls back to the default.
	os.WriteFile(filepath.Join(data, feedsSettingFile), []byte(`{"minutes":1}`), 0o640)
	if s.feedsEvery() != 5 {
		t.Errorf("an out-of-list setting was used: %d", s.feedsEvery())
	}
}

// The update runs at start and again only when the interval has passed, and
// the page says what the last one did.
func TestAutoFeeds(t *testing.T) {
	old := feedPoll
	feedPoll = 2 * time.Millisecond
	defer func() { feedPoll = old }()

	var mu sync.Mutex
	clock := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	var runs [][]string
	out, fail := "  kev   unchanged\n", error(nil)
	s := &Server{Env: t.TempDir(), Data: t.TempDir(), Token: "tok", Host: host, Zone: time.FixedZone("test", -8*3600),
		Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return clock },
		Run: func(_ context.Context, args []string) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			runs = append(runs, args)
			return out, fail
		}}
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(runs) }
	waitFor := func(n int) {
		t.Helper()
		for i := 0; i < 2000 && count() < n; i++ {
			time.Sleep(time.Millisecond)
		}
		if count() != n {
			t.Fatalf("%d updates ran, want %d", count(), n)
		}
	}
	set := func(advance time.Duration, o string, e error) {
		mu.Lock()
		clock, out, fail = clock.Add(advance), o, e
		mu.Unlock()
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { s.AutoFeeds(ctx); done <- true }()

	waitFor(1)
	if got := strings.Join(runs[0], " "); got != "feeds update -data "+s.Data {
		t.Errorf("ran %q", got)
	}
	set(4*time.Minute, "  kev   updated (1.2 MB, sha256 abc)\n", nil)
	time.Sleep(30 * time.Millisecond)
	if count() != 1 {
		t.Fatal("an update ran before the interval had passed")
	}
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, "Last check 2026-12-02 04:00: nothing new.") {
		t.Error("the page does not report the first update")
	}
	set(time.Minute, "  kev   updated (1.2 MB, sha256 abc)\n", nil)
	waitFor(2)
	time.Sleep(10 * time.Millisecond)
	if v := s.feedsView(); !strings.Contains(v.Last, "new data arrived") {
		t.Errorf("after new data: %q", v.Last)
	}

	// A longer interval takes effect without a restart.
	if err := s.setFeedsEvery(60); err != nil {
		t.Fatal(err)
	}
	set(30*time.Minute, "  kev   FAILED, keeping the previous copy: timeout\n  epss  unchanged\n", nil)
	time.Sleep(30 * time.Millisecond)
	if count() != 2 {
		t.Fatal("the longer interval was ignored")
	}
	set(30*time.Minute, "  kev   FAILED, keeping the previous copy: timeout\n  epss  unchanged\n", nil)
	waitFor(3)
	time.Sleep(10 * time.Millisecond)
	if v := s.feedsView(); !strings.Contains(v.Last, "1 of the sources could not be fetched") {
		t.Errorf("after a failed source: %q", v.Last)
	}
	set(61*time.Minute, "", errors.New("exit status 1"))
	waitFor(4)
	time.Sleep(10 * time.Millisecond)
	if v := s.feedsView(); !strings.Contains(v.Last, "did not work") {
		t.Errorf("after a failed run: %q", v.Last)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("AutoFeeds did not stop")
	}
}
