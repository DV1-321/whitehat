package ui

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The page assesses by itself once for an inventory that has arrived and been
// left alone, and never collects.
func TestAutoAssess(t *testing.T) {
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	var ran [][]string
	s := &Server{Env: env, Data: "D", Token: "tok", Host: host, Model: "m1", Second: "m2", Ollama: "http://127.0.0.1:1",
		Run: func(_ context.Context, args []string) (string, error) {
			ran = append(ran, args)
			return "", nil
		}}
	ctx := context.Background()
	var tried time.Time

	// Nothing collected: nothing to do.
	if tried = s.autoOnce(ctx, tried); len(ran) != 0 {
		t.Fatalf("ran %v", ran)
	}
	// An inventory that is still being written is left for the next look.
	inv := filepath.Join(env, "inventory", "here-20261202T100000Z.json")
	os.WriteFile(inv, []byte("{}"), 0o640)
	if tried = s.autoOnce(ctx, tried); len(ran) != 0 {
		t.Fatalf("ran on a fresh file: %v", ran)
	}
	// Left alone for a while, it is assessed, with a briefing by both models.
	old := time.Now().Add(-10 * time.Minute)
	os.Chtimes(inv, old, old)
	tried = s.autoOnce(ctx, tried)
	if len(ran) != 1 {
		t.Fatalf("ran %v", ran)
	}
	got := strings.Join(ran[0], " ")
	if !strings.HasPrefix(got, "assess -env "+env) || !strings.Contains(got, "-brief m1") || !strings.Contains(got, "-brief-second m2") || strings.Contains(got, "collect") {
		t.Errorf("args: %s", got)
	}
	// The same inventory is not assessed twice, even if that assessment
	// wrote nothing.
	if s.autoOnce(ctx, tried); len(ran) != 1 {
		t.Errorf("ran again: %v", ran)
	}
	// An assessment newer than the inventory means there is nothing to do.
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1100Z-findings.json"), []byte("{}"), 0o640)
	if s.autoOnce(ctx, time.Time{}); len(ran) != 1 {
		t.Errorf("ran although an assessment is newer: %v", ran)
	}
	if text := s.autoText(); !strings.Contains(text, "assessed by itself at") || !strings.Contains(text, "writes a briefing") {
		t.Errorf("text: %s", text)
	}

	// Without a model there is no briefing, and the button says why.
	s.Model, s.Second = "", ""
	if got := strings.Join(s.assessArgs(), " "); strings.Contains(got, "brief") {
		t.Errorf("args without a model: %s", got)
	}
	code, page, _ := do(t, s, "POST", "/run/brief", nil)
	if code != http.StatusOK || !strings.Contains(page, "needs a local model") || len(ran) != 1 {
		t.Errorf("brief without a model: %d, ran %v", code, ran)
	}
}
