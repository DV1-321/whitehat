package remediate

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A fix that says it has no updater to run is "stuck" with its own reason,
// not a failure, and the check is not asked again.
func TestFixSaysStuck(t *testing.T) {
	var c Control
	for _, k := range Controls {
		if k.ID == "program-updates" {
			c = k
		}
	}
	checks := 0
	run := func(_ context.Context, command, _ string) (string, error) {
		switch command {
		case c.Check:
			checks++
			return "bad:3 programs have a newer version", nil
		case c.Fix:
			return "some noise\nstuck:no updater is installed\n", nil
		}
		return "ok", nil
	}
	opt := Options{Target: "E", LogDir: t.TempDir(), Mode: "asked", Only: []string{c.ID}, Now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	for _, r := range Apply(context.Background(), run, opt) {
		if r.ID != c.ID {
			continue
		}
		if r.State != "stuck" || !strings.Contains(r.Detail, "no updater is installed") || checks != 1 {
			t.Errorf("%+v after %d checks", r, checks)
		}
		return
	}
	t.Error("program-updates was not looked at")
}

// The Linux check never answers "ok" from package lists that are missing or
// old, and the Linux fix reports a missing updater as stuck.
func TestLinuxUpdatesCommands(t *testing.T) {
	for _, c := range Controls {
		if c.ID != "linux-updates" {
			continue
		}
		lists, count := strings.Index(c.Check, "-ctime -7"), strings.Index(c.Check, "apt-get -s")
		if lists < 0 || count < lists || strings.Count(c.Check, "exit 1") != 2 {
			t.Errorf("the check counts updates before it knows the lists are fresh: %s", c.Check)
		}
		if !strings.Contains(c.Fix, "echo 'stuck:") || strings.Contains(c.Fix, "exit 1") {
			t.Errorf("fix: %s", c.Fix)
		}
		return
	}
	t.Error("no linux-updates")
}
