package fix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/remediate"
)

// ownLog lets a test's elevated runs keep their log in a folder of its own.
func ownLog(t *testing.T, elevated bool) {
	t.Helper()
	d, e, p, el := remediate.OwnDir, remediate.OwnEnsure, remediate.OwnProblem, remediate.Elevated
	dir := t.TempDir()
	remediate.OwnDir = func() string { return dir }
	remediate.OwnEnsure = func(string) error { return nil }
	remediate.OwnProblem = func(string) string { return "" }
	remediate.Elevated = func() bool { return elevated }
	t.Cleanup(func() { remediate.OwnDir, remediate.OwnEnsure, remediate.OwnProblem, remediate.Elevated = d, e, p, el })
}

func fwFinding(host string) assess.Finding {
	return assess.Finding{Key: "firewall/" + host + "/off", Host: host, Severity: "high", Title: "the firewall is off", Evidence: []string{"Public"},
		Fixes: []assess.Fix{{Kind: "control", Target: "firewall-on"}, {Kind: "control", Target: "firewall-inbound"}}}
}

// Every fix that stands and can be reversed is offered, wherever it was made,
// also after its finding went away; each by a name that finds it again.
func TestToTakeBack(t *testing.T) {
	ownLog(t, true)
	env := environment(t, "| auto_actions | none |\n")
	made := func(min int, kind, target, host, was, outcome, mode string) {
		remediate.LogFix(env, now.Add(time.Duration(min)*time.Minute), kind, target, host, was, outcome, "was: "+was, mode, "events/"+host+"/x")
	}
	made(1, "service-disable", "Odd Service", "here", "Auto", "fixed", remediate.ModeAlone)
	made(2, "service-disable", "Odd Service", "there", "Auto", "fixed", "asked")
	made(3, "node-line", "24", "here", "", "fixed", "asked")                    // an update stays
	made(4, "router-close", "tcp/3389", "here", `[{"x":1}]`, "failed", "asked") // did part
	made(5, "router-close", "tcp/8080", "here", "", "failed", "asked")          // did nothing
	made(6, "task-disable", `\Odd`, "gone-host", "", "fixed", "asked")          // no host of the charter
	made(7, "block-address", "11.2.3.4", "here", "unblocked", "fixed", "asked") // containment is off by now
	made(8, "service-disable", "Bad'; calc", "here", "Auto", "fixed", "asked")  // no name whitehat would pass on

	why := map[string]string{}
	var order []string
	list := ToTakeBack(env, "here")
	for _, x := range list {
		k := x.Host + " " + x.Target
		order = append(order, k)
		why[k] = x.Why
		if (x.Plan == nil) == (x.Why == "") {
			t.Errorf("%s: a plan and a reason against it: %+v", k, x)
		}
		p, err := ForMade(env, x.ID(), "here")
		if x.Why == "" && (err != nil || p.Blocked != "" || len(p.Steps) != 1 || p.Steps[0].Target != x.Target || p.Host.Name != x.Host) {
			t.Errorf("%s: %v %+v", k, err, p)
		}
	}
	if got := strings.Join(order, ", "); got != `here 11.2.3.4, gone-host \Odd, here tcp/3389, there Odd Service, here Odd Service` {
		t.Errorf("listed: %s", got)
	}
	// On this computer it is the owner's under every setting; elsewhere the
	// charter has to let whitehat reach that host still.
	for k, want := range map[string]string{"here 11.2.3.4": "", "here Odd Service": "", "here tcp/3389": "",
		"there Odd Service": "no longer lets whitehat change anything there", `gone-host \Odd`: "not a host of your charter any more"} {
		if want == "" && why[k] != "" || !strings.Contains(why[k], want) {
			t.Errorf("%s: %q, want %q", k, why[k], want)
		}
	}
	for _, bad := range []string{"", "x", "0123456789abcde", "0123456789ABCDEF", "../../CHARTER.md", "0123456789abcdef"} {
		if _, err := ForMade(env, bad, "here"); err == nil {
			t.Errorf("%q named a fix", bad)
		}
	}
	env2 := environment(t, "| auto_actions | approve |\n| remote_fixes | ssh |\n")
	remediate.LogFix(env2, now, "service-disable", "Odd Service", "there", "Auto", "fixed", "", "asked", "")
	if l := ToTakeBack(env2, "here"); len(l) != 1 || l[0].Why != "" || l[0].Plan.Local {
		t.Errorf("another host whitehat may change: %+v", l)
	}
}

// A fix only the environment folder's log knows is not taken back on this
// computer: that takes administrator rights, and others may write there.
func TestAFixWithoutProofIsNotTakenBack(t *testing.T) {
	ownLog(t, false)
	env := environment(t, "| auto_actions | approve |\n")
	remediate.LogFix(env, now, "service-disable", "Odd Service", "here", "Auto", "fixed", "", "asked", "")
	remediate.LogFix(env, now, "router-close", "tcp/3389", "here", "[]", "fixed", "", "asked", "")
	l := ToTakeBack(env, "here")
	if len(l) != 2 {
		t.Fatalf("%+v", l)
	}
	for _, x := range l {
		if (x.Kind == "service-disable") != strings.Contains(x.Why, "only administrators can write") {
			t.Errorf("%s: %q", x.Kind, x.Why)
		}
	}
}

// Taken back, a fix is left out by everything that acts by itself and by
// "Fix all", and only Fix this makes it again.
func TestTakenBackIsLeftAlone(t *testing.T) {
	ownLog(t, true)
	env := environment(t, "| auto_actions | safe |\n| finding_fixes | alone |\n", fwFinding("here"), svc("here"))
	do := func() (keys []string, steps int, left string) {
		b, err := All(env, "here", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range b.Do {
			keys = append(keys, p.Finding.Key)
			steps += len(p.Steps)
		}
		for _, l := range b.Left {
			left += l.Finding.Key + ": " + l.Why + "\n"
		}
		return keys, steps, left
	}
	if keys, steps, _ := do(); len(keys) != 2 || steps != 3 {
		t.Fatalf("before: %v, %d steps", keys, steps)
	}

	remediate.LogFix(env, now, "service-disable", "Odd Service", "here", "Auto", "fixed", "", remediate.ModeAlone, "events/here/service-path")
	l := ToTakeBack(env, "here")
	if len(l) != 1 {
		t.Fatalf("%+v", l)
	}
	ran := 0
	run := func(_ context.Context, command, target string) (string, error) {
		if ran++; target != "Odd Service" || !strings.Contains(command, "Automatic") {
			t.Errorf("ran %q on %q", command, target)
		}
		return "", nil
	}
	lines := l[0].Plan.Undo(context.Background(), Options{LogDir: env, Now: now.Add(time.Hour), Run: run})
	if done, why := UndoLines(lines); done != 1 || len(why) != 0 || ran != 1 {
		t.Fatalf("undo: %v", lines)
	}
	if len(ToTakeBack(env, "here")) != 0 {
		t.Error("it is still offered")
	}
	keys, _, left := do()
	if len(keys) != 1 || keys[0] != "firewall/here/off" || !strings.Contains(left, "events/here/service-path: you took whitehat's fix of it back on ") {
		t.Errorf("after: %v, left %s", keys, left)
	}
	// The press on the finding itself still plans it.
	if p, err := For(env, "events/here/service-path", "here"); err != nil || p.Blocked != "" || len(p.Steps) != 1 {
		t.Errorf("Fix this: %v %+v", err, p)
	}

	// One of a finding's two protections taken back: the other is kept right.
	log := func(at time.Time, action, outcome string) {
		line := `{"at":"` + at.Format(time.RFC3339) + `","control":"firewall-inbound","host":"here","action":"` + action + `","outcome":"` + outcome + `","mode":"asked"}` + "\n"
		old, _ := os.ReadFile(remediate.LogPath(env))
		os.WriteFile(remediate.LogPath(env), append(old, line...), 0o640)
	}
	log(now, "fix", "fixed")
	log(now.Add(time.Hour), "undo", "undone")
	if _, steps, _ := do(); steps != 1 {
		t.Errorf("%d steps, want only the one nobody took back", steps)
	}
	if got := Leave(env, "here", true); len(got) != 1 || !strings.Contains(got["firewall-inbound"], "you took whitehat's fix of it back") {
		t.Errorf("leave: %v", got)
	}
	if got := Leave(env, "there", false); len(got) != 0 {
		t.Errorf("another host: %v", got)
	}
	// Also with no assessment to go by.
	os.RemoveAll(filepath.Join(env, "reports"))
	if got := Leave(env, "here", true); len(got) != 1 {
		t.Errorf("without an assessment: %v", got)
	}
	log(now.Add(2*time.Hour), "fix", "fixed")
	if got := Leave(env, "here", true); len(got) != 0 {
		t.Errorf("asked for again: %v", got)
	}
}

// Undo by a finding's key is allowed here whatever the charter lets whitehat
// begin, also when blocking addresses is off by now.
func TestForUndoUnderEverySetting(t *testing.T) {
	block := assess.Finding{Key: "events/here/talks-to", Host: "here", Severity: "high", Title: "talks to a bad address", Fixes: []assess.Fix{{Kind: "block-address", Target: "11.2.3.4"}}}
	for _, rules := range []string{"| auto_actions | none |\n", "| auto_actions | approve |\n"} {
		env := environment(t, rules, block, svc("here"), svc("there"))
		if p, err := For(env, block.Key, "here"); err != nil || p.Blocked == "" {
			t.Errorf("%s: the block itself is allowed: %v %+v", rules, err, p)
		}
		for _, key := range []string{block.Key, "events/here/service-path"} {
			if p, err := ForUndo(env, key, "here"); err != nil || p.Blocked != "" {
				t.Errorf("%s%s: %v %q", rules, key, err, p.Blocked)
			}
		}
		if p, err := ForUndo(env, "events/there/service-path", "here"); err != nil || p.Blocked == "" {
			t.Errorf("%sanother host: %v %+v", rules, err, p)
		}
	}
}
