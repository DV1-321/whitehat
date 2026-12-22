package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/fix"
	"whitehat/internal/progress"
	"whitehat/internal/remediate"
)

// "whitehat fix -all" runs each plan once, counts what went away and what is
// still there, and ends the page's note with that count.
func TestFixAll(t *testing.T) {
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	charter := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| pc1 | windows | high | |\n| pc2 | windows | high | me@pc2.example |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n| remote_fixes | ssh |\n"
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(charter), 0o640)
	finding := func(host, name, service string) string {
		return `{"key":"events/` + host + `/` + name + `","host":"` + host + `","severity":"high","title":"` + name + `","fixes":[{"kind":"service-disable","target":"` + service + `"}]}`
	}
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), []byte(`{"environment":"lab","generated_at":"2026-12-02T12:00:00Z","findings":[`+
		strings.Join([]string{finding("pc2", "a", "Odd A"), finding("pc2", "again", "Odd A"), finding("pc2", "b", "Odd B"), finding("pc1", "c", "Odd C")}, ",")+`]}`), 0o640)

	// Odd A can be disabled; Odd B stays as it is whatever is done.
	state := map[string]string{"Odd A": `bad:start type Auto, runs C:\Temp\a.exe`, "Odd B": `bad:start type Auto, runs C:\Temp\b.exe`}
	set := map[string]int{}
	allRun = func(_ context.Context, command, target string) (string, error) {
		if strings.Contains(command, "Set-Service") {
			set[target]++
			if target == "Odd A" {
				state[target] = "ok"
			}
			return "was:Auto\n", nil
		}
		return state[target] + "\n", nil
	}
	defer func() { allRun = nil }()

	if _, err := fixAll(context.Background(), env, "", allOptions{Part: "nowhere", Yes: true}); err == nil {
		t.Error("an unknown part was accepted")
	}
	if _, err := fixAll(context.Background(), env, "", allOptions{Yes: true, NoCheck: true, Prog: true}); err != nil {
		t.Fatal(err)
	}
	if set["Odd A"] != 1 {
		t.Errorf("the fix two findings name ran %d times", set["Odd A"])
	}
	if set["Odd C"] != 0 {
		t.Error("a host the charter gives no way to was changed")
	}
	n, ok := progress.Load(env)
	if !ok || n.Key != fix.AllKey || n.Ended.IsZero() || n.Outcome != progress.Part || n.Gone != 2 || n.Still != 1 ||
		!strings.Contains(n.Result, "fixed 2 of 3 problems. 1 is still there") {
		t.Errorf("note: %+v", n)
	}
	for _, want := range []string{"the same fix ran for another finding", "Still there:\n  pc2: b", "Left for you:\n  pc1: c"} {
		if !strings.Contains(n.Log, want) {
			t.Errorf("details lack %q:\n%s", want, n.Log)
		}
	}

	// With another part to follow, the note stays open and keeps the count.
	progress.Clear(env)
	state["Odd A"] = `bad:start type Auto, runs C:\Temp\a.exe`
	if _, err := fixAll(context.Background(), env, "", allOptions{Part: "here", Yes: true, NoCheck: true, Prog: true, More: true}); err != nil {
		t.Fatal(err)
	}
	if n, _ := progress.Load(env); !n.Ended.IsZero() || n.Gone+n.Still == 0 {
		t.Errorf("a part that is followed by another ended the note: %+v", n)
	}
}

func TestAllSummary(t *testing.T) {
	for _, c := range []struct {
		gone, still   int
		outcome, want string
	}{
		{0, 0, progress.Refused, "Nothing was changed"},
		{1, 0, progress.Fixed, "the 1 problem"},
		{4, 0, progress.Fixed, "all 4 problems"},
		{0, 1, progress.Part, "the problem is still there"},
		{0, 3, progress.Part, "all 3 problems are still there"},
		{2, 1, progress.Part, "fixed 2 of 3 problems. 1 is still there"},
		{1, 2, progress.Part, "fixed 1 of 3 problems. 2 are still there"},
	} {
		if o, text := allSummary(c.gone, c.still); o != c.outcome || !strings.Contains(text, c.want) {
			t.Errorf("%d gone, %d still: %s %q", c.gone, c.still, o, text)
		}
	}
}

// A fix of which no step got anywhere ends with the exit code of "found
// something that is not well", except when the page started it.
func TestNotFixedExitCode(t *testing.T) {
	failed := []remediate.Result{{State: "fail"}, {State: "fail"}}
	part := []remediate.Result{{State: "fail"}, {State: "fixed"}}
	if err := notFixed(failed, false); !errors.Is(err, errFound) {
		t.Errorf("a failed fix ended with %v", err)
	}
	if err := notFixed(failed, true); err != nil {
		t.Errorf("a failed fix for the page ended with %v", err)
	}
	if err := notFixed(part, false); err != nil {
		t.Errorf("a fix that got somewhere ended with %v", err)
	}
}

// A run that fixed nothing and left something must not end as a success,
// and neither must an undo of which no step went back.
func TestEndsThatDidNotWork(t *testing.T) {
	if err := allEnd(0, 2, allOptions{}); !errors.Is(err, errFound) {
		t.Errorf("nothing fixed, two left: %v", err)
	}
	if err := allEnd(1, 2, allOptions{}); err != nil {
		t.Errorf("one fixed: %v", err)
	}
	if err := allEnd(0, 0, allOptions{}); err != nil {
		t.Errorf("nothing to fix: %v", err)
	}
	if err := allEnd(0, 2, allOptions{Prog: true}); err != nil {
		t.Errorf("for the page: %v", err)
	}
	if err := undoEnd([]string{"[not undone] a: no"}); !errors.Is(err, errFound) {
		t.Errorf("no step went back: %v", err)
	}
	if err := undoEnd([]string{"[undone] a", "[not undone] b: no"}); err != nil {
		t.Errorf("one step went back: %v", err)
	}
	if err := undoEnd(nil); err != nil {
		t.Errorf("nothing to undo: %v", err)
	}
}

// Under "only report" a fix is refused, and taking one back on this
// computer is not: the owner could not undo what was done before.
func TestUndoUnderOnlyReport(t *testing.T) {
	none := &charter.Charter{}
	none.Rules.AutoActions = "none"
	p := &fix.Plan{Local: true, Charter: none, Blocked: "only reports"}
	if refusal(p, false) == "" {
		t.Error("a fix ran under only report")
	}
	if why := refusal(p, true); why != "" {
		t.Errorf("an undo on this computer was refused: %s", why)
	}
	p.Local = false
	if refusal(p, true) == "" {
		t.Error("an undo on another computer went ahead under only report")
	}
	asked := &charter.Charter{}
	asked.Rules.AutoActions = "approve"
	if why := refusal(&fix.Plan{Local: true, Charter: asked, Blocked: "another reason"}, true); why == "" {
		t.Error("an undo passed a refusal that is not about only report")
	}
}
