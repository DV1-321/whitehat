package remediate

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The log says which finding a fix was for, so that what whitehat did by
// itself can say how to undo it; a fix of whitehat's own code is named
// through NativeTitle; an update made for a finding is told apart from a
// protection switched back on.
func TestFindingFixesInTheRecord(t *testing.T) {
	old := NativeTitle
	defer func() { NativeTitle = old }()
	NativeTitle = func(kind, target string) (string, bool) {
		if kind == "port-close" && strings.HasPrefix(target, "tcp/") {
			return "Close " + target, true
		}
		return "", false
	}
	env := t.TempDir()
	now := time.Date(2026, 12, 2, 3, 0, 0, 0, time.UTC)
	k, _ := KindByID("service-disable")
	state := "bad:start type Auto"
	run := func(_ context.Context, command, _ string) (string, error) {
		if command == k.Fix {
			state = "ok"
			return "was:Auto\n", nil
		}
		return state + "\n", nil
	}
	r := ApplyOne(context.Background(), run, "service-disable", "OddSvc", "pc1", Options{LogDir: env, Mode: ModeAlone, Now: now, Finding: "events/pc1/odd"})
	if r.State != "fixed" {
		t.Fatalf("fix: %+v", r)
	}
	LogFix(env, now.Add(time.Minute), "port-close", "tcp/8081", "pc1", "", "fixed", "rule added", ModeAlone, "unused/pc1/port-tcp-8081")
	LogFix(env, now.Add(2*time.Minute), "port-close", "udp/1", "pc1", "", "fixed", "", ModeAlone, "x")
	appendLog(env, logEntry{At: now.Add(3 * time.Minute), ID: "node-line", Target: "22", Where: "pc1", Action: "fix", Outcome: "fixed", Mode: ModeAlone})

	acts := Alone(env, now.Add(-time.Hour))
	byTarget := map[string]Act{}
	for _, a := range acts {
		byTarget[a.Target] = a
	}
	if len(acts) != 3 {
		t.Fatalf("acts: %+v", acts)
	}
	if a := byTarget["OddSvc"]; !a.Finding || a.Key != "events/pc1/odd" || !a.Fixed || a.Control.Repeats {
		t.Errorf("the service fix: %+v", a)
	}
	if a := byTarget["tcp/8081"]; !a.Finding || a.Key != "unused/pc1/port-tcp-8081" || a.Control.Title != "Close tcp/8081" {
		t.Errorf("the port whitehat closed: %+v", a)
	}
	if a := byTarget["22"]; !a.Finding || a.Key != "" || !a.Control.Repeats {
		t.Errorf("an update for a finding, from an older log: %+v", a)
	}
	made := map[string]Made{}
	for _, m := range Fixes(env, now.Add(-time.Hour)) {
		made[m.Target] = m
	}
	if m, ok := made["tcp/8081"]; !ok || m.Key != "unused/pc1/port-tcp-8081" || m.Title != "Close tcp/8081" || !m.Alone {
		t.Errorf("the closed port is not followed: %+v", made)
	}
	if m := made["OddSvc"]; m.Key != "events/pc1/odd" {
		t.Errorf("the service fix is followed without its finding: %+v", m)
	}
	if _, ok := made["udp/1"]; ok {
		t.Error("a target whitehat cannot name is followed")
	}
}
