package remediate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// A command stopped at its time limit says so in words, with the time it
// had; over SSH it names the other computer.
func TestTooLongWords(t *testing.T) {
	for d, want := range map[time.Duration]string{
		3 * time.Minute:         "3 minutes",
		50 * time.Minute:        "50 minutes",
		time.Minute:             "1 minute",
		40 * time.Second:        "40 seconds",
		time.Second:             "1 second",
		50 * time.Millisecond:   "1 second",
		90 * time.Second:        "2 minutes",
		20*time.Minute + 10e9:   "20 minutes",
		1500 * time.Millisecond: "2 seconds",
	} {
		if got := span(d); got != want {
			t.Errorf("span(%v) = %q, want %q", d, got, want)
		}
	}
	here := &TooLongError{Most: 3 * time.Minute}
	if got := here.Error(); got != "it did not answer within 3 minutes, so whitehat stopped waiting" {
		t.Errorf("here: %q", got)
	}
	away := &TooLongError{Away: true, Most: 20 * time.Minute}
	if got := away.Error(); got != "the other computer did not answer within 20 minutes, so whitehat stopped waiting" {
		t.Errorf("away: %q", got)
	}
	if !errors.Is(error(here), context.DeadlineExceeded) || errors.Is(error(here), context.Canceled) {
		t.Error("a command stopped at its limit is not found as a deadline that passed")
	}
}

// The limit of a command is three minutes, or the minutes of its control.
func TestLimit(t *testing.T) {
	ctx := context.Background()
	if limit(ctx) != 3*time.Minute || limit(context.WithValue(ctx, minutesKey{}, 2)) != 3*time.Minute || limit(context.WithValue(ctx, minutesKey{}, 50)) != 50*time.Minute {
		t.Error("limit")
	}
}

// Only a command that ran into its own limit is said to have taken too
// long, not one whose caller gave up or was itself out of time.
func TestRanOut(t *testing.T) {
	parent, stop := context.WithCancel(context.Background())
	ctx, cancel := context.WithTimeout(parent, time.Millisecond)
	defer cancel()
	<-ctx.Done()
	if !ranOut(ctx, parent) {
		t.Error("its own limit passed, and it is not said")
	}
	stop()
	if ranOut(ctx, parent) {
		t.Error("the caller gave up, and the command's limit is blamed")
	}
	gone, cancel2 := context.WithCancel(context.Background())
	cancel2()
	late, cancel3 := context.WithTimeout(gone, time.Hour)
	defer cancel3()
	if ranOut(late, gone) {
		t.Error("a cancelled command is said to have run into its limit")
	}
}

// A check that ran into the limit reads "could not be checked: it did not
// answer within 3 minutes ...", not "exit status 1:"; a fix likewise.
func TestTooLongInResults(t *testing.T) {
	c := control(t, "firewall-on")
	run := func(ctx context.Context, _, _ string) (string, error) {
		return "", &TooLongError{Most: limit(ctx)}
	}
	r := check(context.Background(), run, c, "")
	if r.State != "error" || r.Detail != "could not be checked: it did not answer within 3 minutes, so whitehat stopped waiting" {
		t.Errorf("check: %+v", r.Detail)
	}
	wu := control(t, "windows-updates")
	slowFix := func(ctx context.Context, command, _ string) (string, error) {
		if command == wu.Fix {
			return "", &TooLongError{Most: limit(ctx)}
		}
		return "bad:2 offered and not installed: A; B", nil
	}
	opt := Options{LogDir: t.TempDir(), Mode: "asked", Only: []string{wu.ID}, Now: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)}
	for _, r := range Apply(context.Background(), slowFix, opt) {
		if r.ID == wu.ID && (r.State != "failed" || !strings.HasSuffix(r.Detail, "; the fix failed: it did not answer within 50 minutes, so whitehat stopped waiting")) {
			t.Errorf("fix: %s %q", r.State, r.Detail)
		}
	}
}
