package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/fix"
	"whitehat/internal/progress"
	"whitehat/internal/remediate"
)

// takenLine is what the whitehat of another computer answers about one fix
// that was taken back there an hour ago.
func takenLine(kind, target string) string {
	var b strings.Builder
	remediate.WriteTaken(&b, []remediate.Taken{{Kind: kind, Target: target, At: time.Now().UTC().Add(-time.Hour)}})
	return b.String()
}

// takenLab is an environment of two computers where whitehat may do all it can
// on the other one, with a finding there for each service.
func takenLab(t *testing.T, services ...string) string {
	t.Helper()
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| pc1 | windows | high | |\n| pc2 | windows | high | me@pc2.example |\n\n"+
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | safe |\n| remote_fixes | alone |\n| finding_fixes | alone |\n"), 0o640)
	var list []string
	for _, s := range services {
		list = append(list, `{"key":"events/pc2/`+strings.ReplaceAll(strings.ToLower(s), " ", "-")+`","host":"pc2","severity":"high","title":"about `+s+`","fixes":[{"kind":"service-disable","target":"`+s+`"}]}`)
	}
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), []byte(`{"environment":"lab","generated_at":"`+time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)+`","findings":[`+strings.Join(list, ",")+`]}`), 0o640)
	return env
}

// Two computers look after each other. What the owner took back at the one,
// the other's whitehat does not make again over SSH, neither by itself nor
// with "Fix all"; it asks once, and only when there is something to fix.
func TestTakenBackOnTheOtherComputer(t *testing.T) {
	ctx := context.Background()
	answer, asked := "", 0
	var set []string
	state := map[string]string{}
	allRun = func(_ context.Context, command, target string) (string, error) {
		switch {
		case command == remediate.RemoteTaken:
			asked++
			if answer == "" {
				return "", errors.New("exit status 2")
			}
			return answer, nil
		case strings.Contains(command, "Set-Service"):
			set = append(set, target)
			state[target] = "ok"
			return "was:Auto\n", nil
		}
		return state[target] + "\n", nil
	}
	defer func() { allRun = nil }()
	reset := func() {
		set, asked = nil, 0
		for _, s := range []string{"Odd A", "Odd B"} {
			state[s] = `bad:start type Auto, runs C:\Temp\x.exe`
		}
	}

	env := takenLab(t, "Odd A", "Odd B")
	reset()
	answer = takenLine("service-disable", "Odd A")
	if d := fixFindings(ctx, env, "here", time.Now().UTC()); d.Fixed != 1 || strings.Join(set, ",") != "Odd B" || asked != 1 {
		t.Errorf("by itself: %+v, disabled %v, asked %d times", d, set, asked)
	}

	env = takenLab(t, "Odd A", "Odd B")
	reset()
	if _, err := fixAll(ctx, env, "", allOptions{Yes: true, NoCheck: true, Prog: true}); err != nil {
		t.Fatal(err)
	}
	n, _ := progress.Load(env)
	if strings.Join(set, ",") != "Odd B" || !strings.Contains(n.Log, "about Odd A (pc2): whitehat's fix of it was taken back on that computer on ") {
		t.Errorf("Fix all: disabled %v, details\n%s", set, n.Log)
	}

	// Fix this for that very finding makes it again, and from then on this
	// computer keeps it right.
	reset()
	p, err := fix.For(env, "events/pc2/odd-a", "pc1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Apply(ctx, fix.Options{LogDir: env, Now: time.Now().UTC(), Run: allRun}); err != nil || strings.Join(set, ",") != "Odd A" {
		t.Fatalf("Fix this: %v %v", err, set)
	}
	if q, took := askThere(env).without(ctx, p, allRun); len(q.Steps) != 1 || !took.IsZero() {
		t.Errorf("asked for again from here, and still left alone: %+v", q.Steps)
	}

	// A computer that does not answer the question is protected as before.
	env = takenLab(t, "Odd A")
	reset()
	answer = ""
	if d := fixFindings(ctx, env, "here", time.Now().UTC()); d.Fixed != 1 {
		t.Errorf("no answer: %+v", d)
	}
}

// Taking a fix back keeps the page's note of its own: how it went, and what
// whitehat does from then on.
func TestUndoRun(t *testing.T) {
	ctx := context.Background()
	env := takenLab(t)
	now := time.Now().UTC()
	remediate.LogFix(env, now.Add(-time.Hour), "service-disable", "Odd A", "pc2", "Auto", "fixed", "", remediate.ModeAlone, "events/pc2/odd-a")
	list := fix.ToTakeBack(env, "pc1")
	if len(list) != 1 || list[0].Plan == nil {
		t.Fatalf("%+v", list)
	}
	p, id := list[0].Plan, list[0].ID()
	do := func(run remediate.Runner) (progress.Note, error) {
		progress.Clear(env)
		tr := progress.Open(env, p.Finding.Title, p.Host.Name, progress.UndoKey(id), []string{progress.Fix, progress.Check})
		err := undoRun(ctx, env, "", p, fix.Options{LogDir: env, Now: now, Run: run}, tr, true)
		n, _ := progress.Load(env)
		return n, err
	}
	n, err := do(func(context.Context, string, string) (string, error) { return "", errors.New("access is denied") })
	if err != nil || n.Outcome != progress.Failed || !n.Undoing() || !strings.Contains(n.Result, "could not be taken back") || !strings.Contains(n.Result, "ccess is denied") {
		t.Errorf("an undo that failed: %v %+v", err, n)
	}
	if err := undoRun(ctx, env, "", p, fix.Options{LogDir: env, Now: now, Run: func(context.Context, string, string) (string, error) { return "", errors.New("no") }}, nil, true); !errors.Is(err, errFound) {
		t.Errorf("in a terminal an undo that failed ended with %v", err)
	}
	n, err = do(func(context.Context, string, string) (string, error) { return "", nil })
	if err != nil || n.Outcome != progress.Undone || !strings.Contains(n.Result, "until you ask for the fix again") || !strings.Contains(n.Result, "on its own page too") {
		t.Errorf("an undo: %v %+v", err, n)
	}
	if len(fix.ToTakeBack(env, "pc1")) != 0 {
		t.Error("it is still offered")
	}
	if at, all := p.TakenBack(remediate.LoadUndone(env)); !all || at.IsZero() {
		t.Error("it is not kept to")
	}
}
