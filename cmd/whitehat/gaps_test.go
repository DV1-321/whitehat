package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/remediate"
)

func TestExplainGaps(t *testing.T) {
	if remediate.ThisOS() != "windows" {
		t.Skip("Windows' log is read on Windows only")
	}
	now := time.Date(2026, 3, 4, 16, 0, 0, 0, time.UTC)
	gap := agent.Span{From: now.Add(-9 * time.Hour), To: now.Add(-2 * time.Hour)}
	st := agent.State{WatchGapHost: "pc1", WatchGaps: []agent.Span{gap}, Hosts: []agent.Host{{Name: "pc1", Local: true}, {Name: "pc2"}}}
	old := readPower
	defer func() { readPower = old }()
	asked := 0
	readPower = func(context.Context) (string, error) {
		asked++
		return "ev 1074 2026-03-04T07:01:00Z\nev 6005 2026-03-04T13:59:00Z\nac-sleep 0\ndone\n", nil
	}
	env := t.TempDir()
	s, did := explainGaps(context.Background(), env, st, false, now)
	if !did || !s.OK || !strings.Contains(s.Note, "switched off or restarted") {
		t.Fatalf("step: %+v %v", s, did)
	}
	// Once explained, the log is not read for it again.
	agent.FillCauses(env, st.WatchGaps)
	if _, did := explainGaps(context.Background(), env, st, false, now); did || asked != 1 {
		t.Fatalf("asked %d times", asked)
	}
	// A watch on another host is not explained from this computer's log, and
	// a dry run reads nothing.
	other := agent.State{WatchGapHost: "pc2", WatchGaps: []agent.Span{gap}, Hosts: st.Hosts}
	if _, did := explainGaps(context.Background(), t.TempDir(), other, false, now); did || asked != 1 {
		t.Fatal("another host's stretch explained from this computer's log")
	}
	fresh := agent.State{WatchGapHost: "pc1", WatchGaps: []agent.Span{gap}, Hosts: st.Hosts}
	if _, did := explainGaps(context.Background(), t.TempDir(), fresh, true, now); did || asked != 1 {
		t.Fatal("a dry run read the log")
	}
	// A log that cannot be read is a step that failed, and concludes nothing.
	readPower = func(context.Context) (string, error) { return "", errors.New("no") }
	dir := t.TempDir()
	if s, did := explainGaps(context.Background(), dir, fresh, false, now); !did || s.OK {
		t.Fatalf("unreadable log: %+v %v", s, did)
	}
	if agent.FillCauses(dir, fresh.WatchGaps); fresh.WatchGaps[0].Cause != "" {
		t.Fatal("a cause was noted from a log that was not read")
	}
}
