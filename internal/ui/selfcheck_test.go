package ui

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The page looks at whitehat's own scheduled tasks and says what is wrong.
func TestSelfCheckOnThePage(t *testing.T) {
	s := &Server{Env: t.TempDir(), Data: "D", Token: "tok", Host: host}
	if code, body, _ := do(t, s, "GET", "/", nil); code != http.StatusOK || strings.Contains(body, "own scheduled tasks are not working") {
		t.Fatalf("with nothing wrong: %d", code)
	}
	looked := make(chan bool, 4)
	s.Self = func(context.Context) []string {
		looked <- true
		return []string{`"whitehat agent round" starts a program that is not there: C:\old\whitehat.exe <b>`}
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { s.SelfWatch(ctx); close(done) }()
	select {
	case <-looked:
	case <-time.After(5 * time.Second):
		t.Fatal("the page did not look when it started")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(s.selfView()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	_, body, _ := do(t, s, "GET", "/", nil)
	if !strings.Contains(body, said("own scheduled tasks", "own jobs")+" are not working on this computer") || !strings.Contains(body, `C:\old\whitehat.exe &lt;b&gt;`) ||
		!strings.Contains(body, `<form method="post" action="/run/start-with">`) {
		t.Errorf("the page does not say what is wrong with the tasks:\n%s", body)
	}
	stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the look did not end with the page")
	}
}
