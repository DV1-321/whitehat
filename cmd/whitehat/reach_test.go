package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/charter"
	"whitehat/internal/health"
	"whitehat/internal/remediate"
)

const reachCharter = "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | collector | ssh |\n|---|---|---|---|---|\n| pc1 | windows | high | osquery | |\n| pc2 | windows | high | osquery | me@pc2.example |\n\n" +
	"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | safe |\n| remote_fixes | alone |\n| scheduled_collection | hosts |\n"

// With remote_fixes: alone, a round puts right on another host what it may
// put right alone here: the quick protections in the round, never an updater
// of the person's own folder, and nothing when the access there has no
// administrator rights or the host does not answer.
func TestFixAway(t *testing.T) {
	if remediate.ThisOS() != "windows" {
		t.Skip("the catalogue for a Windows host is the one a whitehat on Windows carries")
	}
	env := t.TempDir()
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(reachCharter), 0o640)
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !awayAllowed(env, c) {
		t.Fatal("the charter allows it, and it is not allowed")
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	hosts := []agent.Host{{Name: "pc1", Local: true, Fixes: true}, {Name: "pc2", Fixes: true}}

	admin, reachable := "ok", true
	state := map[string]string{}
	var ran, targets []string
	taken, asked := "", 0
	defer func(o func(string) remediate.Runner) { awayRun = o }(awayRun)
	awayRun = func(dest string) remediate.Runner {
		if dest != "me@pc2.example" {
			t.Errorf("reached %q", dest)
		}
		return func(_ context.Context, command, target string) (string, error) {
			targets = append(targets, target)
			if !reachable {
				return "", errors.New("timed out")
			}
			if command == adminProbe {
				return admin + "\n", nil
			}
			if command == remediate.RemoteTaken {
				if asked++; taken == "" {
					return "", errors.New("flag provided but not defined: -taken-back")
				}
				return taken, nil
			}
			for _, k := range remediate.Controls {
				switch command {
				case k.Check:
					if s, ok := state[k.ID]; ok {
						return s + "\n", nil
					}
					return "ok\n", nil
				case k.Fix:
					ran = append(ran, k.ID)
					state[k.ID] = "ok"
					return "", nil
				}
			}
			return "", errors.New("a command that is not in the catalogue")
		}
	}

	state["firewall-on"], state["program-updates"], state["scoop-updates"] = "bad:off for Public", "bad:3 updates", "bad:2 updates"
	steps := fixAway(context.Background(), env, c, hosts, false, now, nil)
	if strings.Join(ran, ",") != "firewall-on" {
		t.Errorf("the quick look ran: %v", ran)
	}
	if len(steps) != 1 || steps[0].ID != "away" || !steps[0].OK || steps[0].Note != "pc2: 1 put right" {
		t.Errorf("steps: %+v", steps)
	}
	for _, tg := range targets {
		if tg != "" {
			t.Errorf("this computer's folder %q was handed to the other host", tg)
		}
	}
	acts := remediate.Alone(env, now.Add(-time.Hour))
	if len(acts) != 1 || acts[0].Host != "pc2" || acts[0].Control.ID != "firewall-on" || !acts[0].Fixed {
		t.Errorf("log: %+v", acts)
	}
	if r := agent.LoadReach(env)["pc2"]; !r.FixTried.Equal(now) || r.FixWhy != "" {
		t.Errorf("note: %+v", r)
	}

	// Nothing wrong: no step, so a round that found all well says nothing.
	hosts[1].Reach = agent.LoadReach(env)["pc2"]
	if steps = fixAway(context.Background(), env, c, hosts, false, now.Add(time.Hour), nil); len(steps) != 0 {
		t.Errorf("steps when all is well: %+v", steps)
	}
	// Within the hour it is not looked at again.
	hosts[1].Reach = agent.LoadReach(env)["pc2"]
	before := len(targets)
	fixAway(context.Background(), env, c, hosts, false, now.Add(70*time.Minute), nil)
	if len(targets) != before {
		t.Error("a host looked at ten minutes ago was reached again")
	}

	// Taken back at that computer: it stays so, and nothing is said about it.
	// The other protection is put right, and the question is asked once.
	state["firewall-on"], state["uac-on"], ran, asked = "bad:off for Public", "bad:off", nil, 0
	taken = takenLine("control", "firewall-on")
	hosts[1].Reach = agent.Reached{}
	fixAway(context.Background(), env, c, hosts, false, now.Add(90*time.Minute), nil)
	if strings.Join(ran, ",") != "uac-on" || asked != 1 {
		t.Errorf("taken back there: ran %v, asked %d times", ran, asked)
	}
	state["firewall-on"], taken, ran, asked = "ok", "", nil, 0
	hosts[1].Reach = agent.Reached{}
	fixAway(context.Background(), env, c, hosts, false, now.Add(100*time.Minute), nil)
	if asked != 0 {
		t.Error("asked though there was nothing to fix")
	}

	// The updaters are the other pass, and scoop's is never run from afar.
	ran = nil
	hosts[1].Reach = agent.Reached{}
	fixAway(context.Background(), env, c, hosts, true, now.Add(2*time.Hour), nil)
	if strings.Join(ran, ",") != "" {
		t.Errorf("an updater nobody ticked ran: %v", ran)
	}
	c.Rules.AutoAlso = []string{"program-updates", "scoop-updates"}
	fixAway(context.Background(), env, c, hosts, true, now.Add(3*time.Hour), nil)
	if strings.Join(ran, ",") != "program-updates" {
		t.Errorf("the updaters' pass ran: %v", ran)
	}

	// No administrator rights there, or no answer: nothing is tried, and the
	// note says which.
	state["firewall-on"], ran = "bad:off", nil
	admin = "bad"
	fixAway(context.Background(), env, c, hosts, false, now.Add(4*time.Hour), nil)
	if len(ran) != 0 || agent.LoadReach(env)["pc2"].FixWhy != "no-admin" {
		t.Errorf("without administrator rights: ran %v, note %+v", ran, agent.LoadReach(env)["pc2"])
	}
	reachable = false
	fixAway(context.Background(), env, c, hosts, false, now.Add(5*time.Hour), nil)
	if len(ran) != 0 || agent.LoadReach(env)["pc2"].FixWhy != "unreachable" {
		t.Errorf("unreachable: ran %v, note %+v", ran, agent.LoadReach(env)["pc2"])
	}

	// The charter's word is needed: ssh alone lets a person send a fix, and
	// lets whitehat send none by itself.
	c.Rules.RemoteFixes = "ssh"
	if awayAllowed(env, c) {
		t.Error("remote_fixes: ssh lets whitehat act alone on other hosts")
	}
	c.Rules.RemoteFixes, c.Rules.AutoActions = "alone", "approve"
	if awayAllowed(env, c) {
		t.Error("acting alone on other hosts without auto_actions: safe")
	}
}

// A round starts whitehat's own task again when it has stopped: only a task
// whose whole command is whitehat's own, that is not disabled and not
// running, and the same one not twice within six hours.
func TestRevive(t *testing.T) {
	env := t.TempDir()
	self, _ := os.Executable()
	want := health.Want(self)
	watch := health.Task{Name: health.WatchTask, State: "Ready", Program: `C:\Windows\System32\conhost.exe`, Level: "Highest",
		Arguments: `--headless "` + want + `" watch -popup -env "` + env + `"`}
	alone := health.Task{Name: health.AloneTask, State: "Ready", Program: want, Level: "Highest", Arguments: `remediate -apply -auto -env "` + env + `"`}
	if thisOS != "windows" { // a job of systemd or launchd, which only root starts
		watch.Program, watch.Arguments = want, `watch -env "`+env+`" -host pc1`
		defer func(o func() bool) { elevated = o }(elevated)
		elevated = func() bool { return true }
	}
	if why := health.Startable(watch, want, env, nil); why != "" {
		t.Fatalf("the watch as the script registers it cannot be started: %s", why)
	}
	if why := health.Startable(alone, want, env, nil); why != "" {
		t.Fatalf("the task that acts alone cannot be started: %s", why)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var started []string
	fail := false
	defer func(o func(context.Context, string) error) { startTask = o }(startTask)
	startTask = func(_ context.Context, name string) error {
		started = append(started, name)
		if fail {
			return errors.New("access is denied")
		}
		return nil
	}
	ctx := context.Background()
	stopped := agent.State{Now: now, WatchStopped: true, AloneOn: true, AloneRun: now.Add(-time.Hour)}

	// Nothing has stopped: nothing is started.
	if s := revive(ctx, env, []health.Task{watch, alone}, nil, agent.State{Now: now, AloneOn: true, AloneRun: now}, false, now); len(s) != 0 || len(started) != 0 {
		t.Errorf("started %v when nothing had stopped", started)
	}
	// A dry run starts nothing.
	revive(ctx, env, []health.Task{watch, alone}, nil, stopped, true, now)
	if len(started) != 0 {
		t.Errorf("a dry run started %v", started)
	}
	// Tasks that are not to be started.
	disabled, running, other, edited := watch, watch, watch, watch
	disabled.State, running.State = "Disabled", "Running"
	other.Arguments = `--headless "C:\Users\me\whitehat.exe" watch -popup -env "` + env + `"`
	if thisOS != "windows" {
		other.Program, other.Arguments = "/home/me/whitehat", watch.Arguments
	}
	edited.Arguments += ` & calc.exe`
	for name, task := range map[string]health.Task{"disabled": disabled, "running": running, "another copy": other, "an edited command": edited} {
		if s := revive(ctx, env, []health.Task{task}, nil, stopped, false, now); len(s) != 0 || len(started) != 0 {
			t.Errorf("%s was started: %v", name, started)
		}
	}
	if s := revive(ctx, env, []health.Task{watch}, []health.Problem{{Task: health.WatchTask, Code: "unsafe"}}, stopped, false, now); len(s) != 0 {
		t.Error("a task that starts whitehat from a place that is not safe was started")
	}

	// The watch has stopped; the task that acts alone ran an hour ago.
	s := revive(ctx, env, []health.Task{watch, alone}, nil, stopped, false, now)
	if strings.Join(started, ",") != health.WatchTask || len(s) != 1 || s[0].ID != "revive" || !s[0].OK || s[0].Note != health.WatchTask {
		t.Errorf("started %v, steps %+v", started, s)
	}
	// Not again within six hours, and again after them.
	if s = revive(ctx, env, []health.Task{watch}, nil, stopped, false, now.Add(time.Hour)); len(s) != 0 {
		t.Error("the same task was started again within the hour")
	}
	if s = revive(ctx, env, []health.Task{watch}, nil, stopped, false, now.Add(7*time.Hour)); len(s) != 1 {
		t.Error("the task was not started again after six hours")
	}
	// Acting alone has been silent for two days; the start fails, and says so.
	started, fail = nil, true
	silent := agent.State{Now: now, AloneOn: true, AloneRun: now.Add(-48 * time.Hour)}
	s = revive(ctx, env, []health.Task{watch, alone}, nil, silent, false, now)
	if strings.Join(started, ",") != health.AloneTask || len(s) != 1 || s[0].OK || !strings.Contains(s[0].Note, "access is denied") {
		t.Errorf("started %v, steps %+v", started, s)
	}
	if thisOS != "windows" {
		elevated = func() bool { return false }
		if started = nil; len(revive(ctx, t.TempDir(), []health.Task{watch}, nil, stopped, false, now)) != 0 || len(started) != 0 {
			t.Error("a job of root was started without root's rights")
		}
		elevated = func() bool { return true }
	}
	// With acting alone off in the charter its task is left be.
	started = nil
	silent.AloneOn = false
	if revive(ctx, t.TempDir(), []health.Task{alone}, nil, silent, false, now); len(started) != 0 {
		t.Error("the task that acts alone was started though the charter does not allow acting alone")
	}
}

// What came of reading another host is noted: since when it fails, and
// nothing once it works.
func TestReadAwayNotes(t *testing.T) {
	env := t.TempDir()
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(reachCharter), 0o640)
	defer func(o func(string) remediate.Runner) { remoteRun = o }(remoteRun)
	remoteRun = func(string) remediate.Runner {
		return func(context.Context, string, string) (string, error) { return "", errors.New("connection timed out") }
	}
	t1 := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	if err := readAway(context.Background(), env, "", "pc2", "its inventory is old", t1); err == nil {
		t.Fatal("a host that does not answer was read")
	}
	readAway(context.Background(), env, "", "pc2", "its inventory is old", t1.Add(7*time.Hour))
	if r := agent.LoadReach(env)["pc2"]; !r.ReadFailed.Equal(t1) || !r.ReadTried.Equal(t1.Add(7*time.Hour)) {
		t.Errorf("note: %+v", r)
	}
	// A host the charter gives no way to is refused before anything is sent.
	if err := readAway(context.Background(), env, "", "pc9", "x", t1); err == nil || !strings.Contains(err.Error(), "not one of the hosts") {
		t.Errorf("an unknown host: %v", err)
	}
}
