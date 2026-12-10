package remediate

import (
	"context"
	"strings"
	"testing"
	"time"
)

// An updater that leaves some programs for a person: fewer left is "fixed",
// none installed is "stuck" and no failure, and a run alone does not try
// again within a day.
func TestPartialAndEvery(t *testing.T) {
	var c Control
	for _, k := range Controls {
		if k.ID == "program-updates" {
			c = k
		}
	}
	if !c.Partial || c.Every != 24*time.Hour || !c.Also || c.Safe || c.Undo != "" {
		t.Fatalf("program-updates: %+v", c)
	}
	if !c.here() {
		t.Skip("the catalogue of this system has no program-updates")
	}
	left, after, fixes := 5, 2, 0
	run := func(_ context.Context, command, _ string) (string, error) {
		switch command {
		case c.Check:
			if left == 0 {
				return "ok", nil
			}
			return "bad:" + string(rune('0'+left)) + " programs have a newer version: A; B", nil
		case c.Fix:
			fixes++
			left = after
			return "", nil
		}
		return "ok", nil
	}
	dir := t.TempDir()
	at := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	opt := Options{LogDir: dir, Mode: ModeAlone, Where: "here", Alone: true, Now: at, Also: []string{"program-updates"}}
	state := func(rs []Result) Result {
		for _, r := range rs {
			if r.ID == "program-updates" {
				return r
			}
		}
		t.Fatal("program-updates was not looked at")
		return Result{}
	}
	if r := state(Apply(context.Background(), run, opt)); r.State != "fixed" || !strings.Contains(r.Detail, "what is left needs a person: 2 programs") {
		t.Errorf("fewer left: %+v", r)
	}
	// An hour later two are still there: not tried again.
	opt.Now = at.Add(time.Hour)
	if r := state(Apply(context.Background(), run, opt)); r.State != "bad" || fixes != 1 || !strings.Contains(r.Detail, "tried at 2026-12-05 09:00 UTC") {
		t.Errorf("within a day: %+v, %d fixes", r, fixes)
	}
	// A person who asks is not held back by that.
	asked := Options{LogDir: dir, Mode: "asked", Now: at.Add(2 * time.Hour), Only: []string{"program-updates"}}
	if r := state(Apply(context.Background(), run, asked)); r.State != "stuck" || fixes != 2 {
		t.Errorf("asked: %+v, %d fixes", r, fixes)
	}
	// A day after its own try it tries again, and installing none is "stuck".
	opt.Now = at.Add(25 * time.Hour)
	if r := state(Apply(context.Background(), run, opt)); r.State != "stuck" || fixes != 3 || !strings.Contains(r.Detail, "needs a person") {
		t.Errorf("a day later: %+v, %d fixes", r, fixes)
	}
	// Neither outcome is listed as a failure of acting alone.
	for _, a := range Alone(dir, at.Add(-time.Hour)) {
		if !a.Fixed {
			t.Errorf("listed as failed: %+v", a)
		}
	}
	// Not named in the charter: not looked at.
	opt.Also = nil
	for _, r := range Apply(context.Background(), run, opt) {
		if r.ID == "program-updates" {
			t.Error("looked at without being named")
		}
	}
}

// A control of another system is never checked, fixed, or offered as the fix
// of a finding.
func TestOtherSystem(t *testing.T) {
	ran := 0
	run := func(context.Context, string, string) (string, error) { ran++; return "bad:1 wrong", nil }
	n := 0
	for _, c := range Controls {
		if c.here() {
			n++
			continue
		}
		if !c.Also || c.Safe {
			t.Errorf("%s: a control of another system must be one the owner names", c.ID)
		}
	}
	if rs := Check(context.Background(), run, "E"); len(rs) != n {
		t.Errorf("checked %d controls, %d are for this system", len(rs), n)
	}
	if _, _, err := Describe("control", "linux-updates"); err == nil {
		t.Error("linux-updates is offered as the fix of a finding, which would send it to another host")
	}
	if count("32 security updates") != 32 || count("none") != -1 || count("") != -1 {
		t.Error("count")
	}
}

// Started over SSH, the updater leaves alone what that connection runs on,
// and the result says so. Updating OpenSSH from an SSH session cut the
// connection in the middle of the work on the first host it was used on.
func TestProgramUpdatesOverSSH(t *testing.T) {
	var c Control
	for _, k := range Controls {
		if k.ID == "program-updates" {
			c = k
		}
	}
	for _, want := range []string{"$env:SSH_CONNECTION", `Microsoft\.OpenSSH|Tailscale\.`, "upgrade --id $id --exact", "'left:'"} {
		if !strings.Contains(c.Fix, want) {
			t.Errorf("the fix lacks %q", want)
		}
	}
	if strings.Contains(c.Fix, "--all") {
		t.Error("the fix updates everything at once, the carrier of an SSH session included")
	}
	if !c.here() {
		t.Skip("the catalogue of this system has no program-updates")
	}
	left := 8
	run := func(_ context.Context, command, _ string) (string, error) {
		switch command {
		case c.Check:
			return "bad:" + string(rune('0'+left)) + " programs have a newer version: A; B", nil
		case c.Fix:
			left = 2
			return "left:Microsoft.OpenSSH.Preview, Tailscale.Tailscale (this connection runs on it)\n", nil
		}
		return "ok", nil
	}
	opt := Options{LogDir: t.TempDir(), Mode: "asked", Now: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC), Only: []string{"program-updates"}}
	for _, r := range Apply(context.Background(), run, opt) {
		if r.ID == "program-updates" && (r.State != "fixed" || !strings.Contains(r.Detail, "left alone: Microsoft.OpenSSH.Preview, Tailscale.Tailscale")) {
			t.Errorf("result: %+v", r)
		}
	}
}
