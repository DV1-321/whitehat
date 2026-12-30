package ui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Assessing without a button press.
//
// While "whitehat ui" runs it looks once a minute whether an inventory has
// arrived that is newer than the newest assessment. If so it runs the same
// fixed "whitehat assess" the Re-assess button runs. With a local model that
// assessment is followed by a briefing (internal/brief): the model looks into
// the findings the person has not been briefed on.
//
// What this does not do: it collects nothing and reaches no host. An
// inventory still arrives because a person collected it, or because the
// charter allows the daily scheduled collection. It changes nothing on any
// host; like the button, it writes reports into the environment folder and
// trims old dated files there.

const (
	autoEvery = time.Minute
	// autoSettle is how long the newest inventory must have been left alone,
	// so that a set of files still being copied is assessed once, whole.
	autoSettle = 2 * time.Minute
)

func (s *Server) assessArgs() []string {
	args := []string{"assess", "-env", s.Env, "-data", s.Data, "-pdf"}
	if s.Model != "" {
		args = append(args, "-brief", s.Model, "-ollama", s.Ollama)
		if s.Second != "" {
			args = append(args, "-brief-second", s.Second)
		}
	}
	return args
}

func (s *Server) briefArgs() []string {
	args := []string{"brief", "-env", s.Env, "-model", s.Model, "-ollama", s.Ollama}
	if s.Second != "" {
		args = append(args, "-second", s.Second)
	}
	return args
}

// newestChange is when the newest file matching the pattern was last written.
func newestChange(pattern string) time.Time {
	var t time.Time
	files, _ := filepath.Glob(pattern)
	for _, f := range files {
		if st, err := os.Stat(f); err == nil && st.ModTime().After(t) {
			t = st.ModTime()
		}
	}
	return t
}

// autoDue reports whether an inventory is waiting to be assessed, and when
// that inventory was written.
func (s *Server) autoDue(tried time.Time) (time.Time, bool) {
	inv := newestChange(filepath.Join(s.Env, "inventory", "*.json"))
	if inv.IsZero() || !inv.After(tried) || s.now().Sub(inv) < autoSettle {
		return inv, false
	}
	return inv, inv.After(newestChange(filepath.Join(s.Env, "reports", "*-findings.json")))
}

// autoOnce assesses if an inventory is waiting. tried is the inventory time
// it last acted on; an inventory is tried once, so a failing assessment is
// not repeated every minute.
func (s *Server) autoOnce(ctx context.Context, tried time.Time) time.Time {
	if s.TakeIn != nil {
		s.TakeIn()
	}
	inv, due := s.autoDue(tried)
	if !due || !s.busy.TryLock() {
		return tried
	}
	defer s.busy.Unlock()
	s.itself.Store(true)
	defer s.itself.Store(false)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	_, err := s.exec(ctx, s.assessArgs())
	note := "whitehat assessed by itself at " + s.now().UTC().Format("2006-01-02 15:04 UTC") + ", because a new inventory had arrived"
	if err != nil {
		note = "whitehat tried to assess a new inventory by itself at " + s.now().UTC().Format("2006-01-02 15:04 UTC") + " and that did not finish cleanly; press Re-assess to see why"
	}
	s.autoMu.Lock()
	s.autoNote = note
	s.autoMu.Unlock()
	return inv
}

// AutoAssess runs until ctx ends.
func (s *Server) AutoAssess(ctx context.Context) {
	t := time.NewTicker(autoEvery)
	defer t.Stop()
	var tried time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tried = s.autoOnce(ctx, tried)
		}
	}
}

// autoText is the line on the page about all this.
func (s *Server) autoText() string {
	what := "While this page runs, whitehat assesses by itself when a new inventory arrives"
	if s.Model != "" {
		what += " and then writes a briefing"
	}
	s.autoMu.Lock()
	defer s.autoMu.Unlock()
	return strings.TrimSuffix(what+". "+s.autoNote, " ")
}
