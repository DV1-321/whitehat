package fix

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/llm"
	"whitehat/internal/snapshot"
)

var now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// environment writes a charter and one assessment into a new folder.
func environment(t *testing.T, rules string, findings ...assess.Finding) string {
	t.Helper()
	env := t.TempDir()
	charter := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n# Charter\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| here | windows | high | |\n| there | windows | high | me@100.64.0.9 |\n| nossh | windows | low | |\n| tux | linux | low | me@100.64.0.8 |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n" + rules
	if err := os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(charter), 0o640); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	b, _ := json.Marshal(map[string]any{"generated_at": now, "findings": findings})
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), b, 0o640)
	return env
}

func svc(host string) assess.Finding {
	return assess.Finding{Key: "events/" + host + "/service-path", Host: host, Severity: "high", Title: "odd service on " + host,
		Fixes: []assess.Fix{{Kind: "service-disable", Target: "Odd Service"}, {Kind: "service-disable", Target: "x'; calc; '"}, {Kind: "file-delete", Target: `C:\x`}}}
}

func TestPlan(t *testing.T) {
	bare := assess.Finding{Key: "banner/here", Host: "here", Severity: "info", Title: "no banner"}
	all := []assess.Finding{svc("here"), svc("there"), svc("nossh"), svc("tux"), bare}

	// auto_actions none: nothing, anywhere.
	env := environment(t, "| auto_actions | none |\n", all...)
	if p, err := For(env, "events/here/service-path", "here"); err != nil || !strings.Contains(p.Blocked, "auto_actions") {
		t.Errorf("none: %v %+v", err, p)
	}

	// approve: this computer only. Of the three fixes the finding names, only
	// the one whitehat knows and whose target is a plain name becomes a step.
	env = environment(t, "| auto_actions | approve |\n", all...)
	p, err := For(env, "events/here/service-path", "here")
	if err != nil || p.Blocked != "" || !p.Local || len(p.Steps) != 1 || p.Steps[0].Target != "Odd Service" {
		t.Fatalf("local plan: %v %+v", err, p)
	}
	if p, _ := For(env, "events/there/service-path", "here"); !strings.Contains(p.Blocked, "remote_fixes") {
		t.Errorf("another host without remote_fixes: %q", p.Blocked)
	}
	if p, _ := For(env, "banner/here", "here"); !p.NoFix {
		t.Errorf("a finding with no fix: %+v", p)
	}
	for _, bad := range []string{"", "../x", "events/here/../../x", "Events/Here", "a b", "x;y"} {
		if _, err := For(env, bad, "here"); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
	if _, err := For(env, "events/gone/service-path", "here"); err == nil {
		t.Error("a finding that is not in the newest assessment was planned")
	}

	// remote_fixes ssh: a Windows host with an ssh column, and nothing else.
	env = environment(t, "| auto_actions | approve |\n| remote_fixes | ssh |\n", all...)
	if p, _ := For(env, "events/there/service-path", "here"); p.Blocked != "" || p.Local || p.Dest != "me@100.64.0.9" {
		t.Errorf("remote plan: %+v", p)
	}
	if p, _ := For(env, "events/nossh/service-path", "here"); !strings.Contains(p.Blocked, "ssh column") {
		t.Errorf("no ssh column: %q", p.Blocked)
	}
	if p, _ := For(env, "events/tux/service-path", "here"); !strings.Contains(p.Blocked, "Windows") {
		t.Errorf("linux host: %q", p.Blocked)
	}

	// Apply runs the compiled-in commands through the runner and logs.
	p, _ = For(env, "events/there/service-path", "here")
	state := `bad:start type Auto, runs C:\Users\x\AppData\Local\Temp\odd.exe`
	var targets []string
	run := func(_ context.Context, command, target string) (string, error) {
		targets = append(targets, target)
		if strings.Contains(command, "Set-Service") {
			state = "ok"
			return "was:Auto\n", nil
		}
		return state + "\n", nil
	}
	res, err := p.Apply(context.Background(), Options{LogDir: env, Now: now, Run: run})
	if err != nil || len(res) != 1 || res[0].State != "fixed" {
		t.Fatalf("apply: %v %+v", err, res)
	}
	for _, tg := range targets {
		if tg != "Odd Service" {
			t.Errorf("a command was given the target %q", tg)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(env, "remediation-log.jsonl")); !strings.Contains(string(b), `"host":"there"`) {
		t.Errorf("log: %s", b)
	}
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now, Run: run}); len(lines) != 1 || !strings.HasPrefix(lines[0], "[undone]") {
		t.Errorf("undo: %v", lines)
	}
}

// A model picks from a list whitehat made. It writes no command and names
// nothing itself.
func TestSuggest(t *testing.T) {
	odd := assess.Finding{Key: "change/here/listeners", Host: "here", Severity: "medium", Title: "new port", Detail: "The service Odd Service listens on port 5000. So do Plain Service and Microsoft Defender Antivirus Service.", Recommendation: "Ask who set it up."}
	ctx := context.Background()
	var shown []llm.Choice
	pickID := func(ids ...string) Picker {
		return func(_ context.Context, _ string, choices []llm.Choice) ([]string, error) {
			shown = choices
			return ids, nil
		}
	}
	// byTitle picks the item whose words hold s.
	byTitle := func(s string) Picker {
		return func(_ context.Context, _ string, choices []llm.Choice) ([]string, error) {
			shown = choices
			for _, c := range choices {
				if strings.Contains(c.Text, s) {
					return []string{c.ID}, nil
				}
			}
			return nil, nil
		}
	}

	// Off by default, even with auto_actions approve; and never asked.
	env := environment(t, "| auto_actions | approve |\n", odd, svc("here"))
	inventory(t, env, "here")
	if _, _, err := Suggest(ctx, env, "change/here/listeners", "here", "m", pickID("f1"), now); err == nil || !strings.Contains(err.Error(), "model_fixes") || shown != nil {
		t.Errorf("model_fixes off: %v, asked %v", err, shown != nil)
	}

	old := assess.Finding{Key: "programs/here/versions", Host: "here", Category: "package-vulns", Severity: "medium", Title: "old Git", Recommendation: "Update Git from its own updater."}
	env = environment(t, "| auto_actions | approve |\n| model_fixes | approve |\n", odd, svc("here"), old)
	inventory(t, env, "here")
	if _, _, err := Suggest(ctx, env, "events/here/service-path", "here", "m", pickID("f1"), now); err == nil || !strings.Contains(err.Error(), "built-in fix") || shown != nil {
		t.Errorf("a finding that has a built-in fix: %v", err)
	}
	// A finding that needs a newer version of a program: no model is asked.
	if _, _, err := Suggest(ctx, env, "programs/here/versions", "here", "m", pickID("f1"), now); err == nil || shown != nil || !strings.Contains(err.Error(), "Update Git from its own updater.") {
		t.Errorf("a finding fixed by an update: asked %v, %v", shown != nil, err)
	}
	if _, _, err := Suggest(ctx, env, "change/here/listeners", "here", "m", nil, now); err == nil {
		t.Error("a suggestion was made without a model")
	}
	if _, _, err := Suggest(ctx, env, "change/here/listeners", "here", "m", func(context.Context, string, []llm.Choice) ([]string, error) { return nil, errors.New("down") }, now); err == nil {
		t.Error("a model that did not answer produced a suggestion")
	}
	// None, and a name that is not on the list: nothing is offered or stored.
	for _, p := range []Picker{pickID(), pickID("f999"), pickID("service-disable")} {
		if _, _, err := Suggest(ctx, env, "change/here/listeners", "here", "m", p, now); err == nil || !strings.Contains(err.Error(), "Ask who set it up.") {
			t.Errorf("no usable pick: %v", err)
		}
	}
	if files, _ := filepath.Glob(filepath.Join(env, "proposals", "*.json")); len(files) != 0 {
		t.Errorf("a suggestion was stored although the model picked nothing: %v", files)
	}

	// The list is the one service the finding names that the inventory shows
	// running from a folder any user can write to. Not the service in Program
	// Files, not the one that protects, not the task the finding does not
	// name, and no protection.
	if len(shown) != 1 || !strings.Contains(shown[0].Text, "Disable the service OddSvc") {
		t.Errorf("the list: %+v", shown)
	}
	// A finding that names nothing of that sort: no model is asked.
	shown = nil
	plain := assess.Finding{Key: "change/here/plain", Host: "here", Severity: "low", Title: "plain", Detail: "Plain Service changed.", Recommendation: "Look at it."}
	envPlain := environment(t, "| auto_actions | approve |\n| model_fixes | approve |\n", plain)
	inventory(t, envPlain, "here")
	if _, _, err := Suggest(ctx, envPlain, "change/here/plain", "here", "m", pickID("f1"), now); err == nil || shown != nil || !strings.Contains(err.Error(), "no model was asked") {
		t.Errorf("nothing to pick from: asked %v, %v", shown != nil, err)
	}

	pr, p, err := Suggest(ctx, env, "change/here/listeners", "here", "m", byTitle("Disable the service OddSvc"), now)
	if err != nil || pr.Kind != "service-disable" || pr.Target != "OddSvc" || pr.Command != "" {
		t.Fatalf("suggest: %v %+v", err, pr)
	}
	if text := pr.Describe(p); !strings.Contains(text, "Disable the service OddSvc") || !strings.Contains(text, "wrote no command") || !strings.Contains(text, "built-in fixes whitehat listed") {
		t.Errorf("the person is not shown the fix: %s", text)
	}
	if _, err := LoadProposal(env, pr.ID, pr.SHA256); err != nil {
		t.Errorf("the stored suggestion does not load: %v", err)
	}

	// A command a model wrote, stored by an older whitehat, is refused: it
	// neither loads nor runs, nor can it be undone as a choice.
	draft := &Proposal{Key: "change/here/listeners", Host: "here", Command: "Set-Service -Name Spooler -StartupType Disabled", Model: "m", At: now}
	if err := draft.store(env); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProposal(env, draft.ID, draft.SHA256); err == nil {
		t.Error("a command a model wrote was loaded")
	}
	if _, err := LoadChoice(env, draft.ID); err == nil {
		t.Error("a command a model wrote was accepted as a choice to undo")
	}
	if _, err := draft.Run(ctx, env, "here", Options{LogDir: env, Now: now, Run: func(context.Context, string, string) (string, error) {
		t.Error("a command a model wrote ran")
		return "", nil
	}}); err == nil {
		t.Error("a command a model wrote was run")
	}
}

// inventory writes one snapshot of a Windows host into the environment.
func inventory(t *testing.T, env, host string) {
	t.Helper()
	s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: host, Platform: "windows", CollectedAt: now.Add(-time.Hour), Tables: map[string]snapshot.Table{
		"services": {Source: "osquery", Rows: []map[string]string{
			{"name": "OddSvc", "display_name": "Odd Service", "path": `C:\Users\x\AppData\Local\Temp\odd.exe`},
			{"name": "PlainSvc", "display_name": "Plain Service", "path": `C:\Program Files\Plain\plain.exe`},
			{"name": "WinDefend", "display_name": "Microsoft Defender Antivirus Service"},
		}},
		"scheduled_tasks": {Source: "osquery", Rows: []map[string]string{{"name": "Odd", "path": `\Odd\Task`}}},
	}}
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	if err := s.Save(filepath.Join(env, "inventory", host+"-20261202T110000Z.json")); err != nil {
		t.Fatal(err)
	}
}

// A model may point at a built-in fix. It writes no command, and what it
// points at is checked against the catalogue, the charter and the inventory.
func TestChoose(t *testing.T) {
	bare := assess.Finding{Key: "change/here/listeners", Host: "here", Severity: "medium", Title: "new port"}
	ctx := context.Background()
	choose := func(env, key, kind, target string) (*Proposal, *Plan, error) {
		return Choose(env, key, "here", "m", kind, target, "because", now)
	}

	env := environment(t, "| auto_actions | approve |\n", bare, svc("here"))
	inventory(t, env, "here")
	if _, _, err := choose(env, "change/here/listeners", "service-disable", "OddSvc"); err == nil || !strings.Contains(err.Error(), "model_fixes") {
		t.Errorf("model_fixes off: %v", err)
	}
	env = environment(t, "| auto_actions | none |\n| model_fixes | approve |\n", bare)
	inventory(t, env, "here")
	if _, _, err := choose(env, "change/here/listeners", "service-disable", "OddSvc"); err == nil {
		t.Error("a choice was taken although the charter says auto_actions: none")
	}

	env = environment(t, "| auto_actions | approve |\n| model_fixes | approve |\n", bare, svc("here"))
	inventory(t, env, "here")
	if _, _, err := choose(env, "events/here/service-path", "service-disable", "OddSvc"); err == nil {
		t.Error("a choice was taken for a finding that has a built-in fix")
	}
	for _, bad := range [][2]string{
		{"file-delete", `C:\x`}, {"", ""}, {"service-disable", "x'; calc; '"}, // not in the catalogue, or not a name
		{"service-disable", "Made Up"}, {"task-disable", `\No\Such`}, // not in the inventory
		{"service-disable", "WinDefend"}, {"service-disable", "Microsoft Defender Antivirus Service"}, {"service-disable", "sshd"}, // protects or records
		{"control", "env-acl"}, {"control", "no-such"}, // only by name, or unknown
	} {
		if _, _, err := choose(env, "change/here/listeners", bad[0], bad[1]); err == nil {
			t.Errorf("the choice %s %q was taken", bad[0], bad[1])
		}
	}
	if files, _ := filepath.Glob(filepath.Join(env, "proposals", "*.json")); len(files) != 0 {
		t.Errorf("a refused choice was stored: %v", files)
	}

	for _, ok := range [][2]string{{"control", "firewall-on"}, {"task-disable", `\Odd\Task`}, {"signin-notice", "default"}, {"service-disable", "Odd Service"}} {
		if _, _, err := choose(env, "change/here/listeners", ok[0], ok[1]); err != nil {
			t.Errorf("the choice %s %q was refused: %v", ok[0], ok[1], err)
		}
	}
	pr, p, err := choose(env, "change/here/listeners", "service-disable", "OddSvc")
	if err != nil || pr.Command != "" || pr.Kind != "service-disable" {
		t.Fatalf("choose: %v %+v", err, pr)
	}
	if text := pr.Describe(p); !strings.Contains(text, "Disable the service OddSvc") || !strings.Contains(text, "wrote no command") || !strings.Contains(text, "-undo -proposal "+pr.ID) {
		t.Errorf("the person is not shown the fix: %s", text)
	}

	// What runs is what was shown.
	if _, err := LoadProposal(env, pr.ID, strings.Repeat("0", 64)); err == nil {
		t.Error("a choice was loaded under another hash")
	}
	file := filepath.Join(env, "proposals", pr.ID+".json")
	orig, _ := os.ReadFile(file)
	for _, change := range [][2]string{{"OddSvc", "WinDefend"}, {`"kind": "service-disable"`, `"kind": "service-disable", "command": "calc"`}} {
		os.WriteFile(file, []byte(strings.Replace(string(orig), change[0], change[1], 1)), 0o640)
		if _, err := LoadProposal(env, pr.ID, pr.SHA256); err == nil {
			t.Errorf("a choice changed on disk (%s) was loaded", change[1])
		}
		if _, err := LoadChoice(env, pr.ID); err == nil {
			t.Errorf("a choice changed on disk (%s) could be undone", change[1])
		}
	}
	os.WriteFile(file, orig, 0o640)
	got, err := LoadProposal(env, pr.ID, pr.SHA256)
	if err != nil {
		t.Fatal(err)
	}

	// It runs whitehat's own commands, with the name in the target only.
	state := `bad:start type Auto, runs C:\Users\x\AppData\Local\Temp\odd.exe`
	var commands, targets []string
	run := func(_ context.Context, command, target string) (string, error) {
		commands, targets = append(commands, command), append(targets, target)
		switch {
		case strings.Contains(command, "-StartupType Disabled"):
			state = "ok"
			return "was:Auto\n", nil
		case strings.Contains(command, "-StartupType Automatic"):
			state = "bad:back"
		}
		return state + "\n", nil
	}
	out, err := got.Run(ctx, env, "here", Options{LogDir: env, Now: now, Run: run})
	if err != nil || !strings.Contains(out, "[fixed]") {
		t.Fatalf("run: %v %q", err, out)
	}
	for i, c := range commands {
		if strings.Contains(c, "OddSvc") || targets[i] != "OddSvc" {
			t.Errorf("the name reached a command line, or the target is wrong: %q %q", c, targets[i])
		}
	}
	if b, _ := os.ReadFile(filepath.Join(env, "remediation-log.jsonl")); !strings.Contains(string(b), "chosen by model:m") || !strings.Contains(string(b), `"target":"OddSvc"`) {
		t.Errorf("log: %s", b)
	}

	// The compiled-in fix has the last word: a thing that is not as its own
	// check requires is left alone, whatever the model chose.
	pr2, _, _ := choose(env, "change/here/listeners", "service-disable", "OddSvc")
	got2, _ := LoadProposal(env, pr2.ID, pr2.SHA256)
	n := len(commands)
	skip := func(_ context.Context, command, _ string) (string, error) {
		commands = append(commands, command)
		return "skip:it does not run from a temporary or per-user folder\n", nil
	}
	if out, _ := got2.Run(ctx, env, "here", Options{LogDir: env, Now: now, Run: skip}); !strings.Contains(out, "[left alone]") || len(commands) != n+1 {
		t.Errorf("a skipped fix: %q, %d commands", out, len(commands)-n)
	}

	// Undo goes by the log.
	c, err := LoadChoice(env, pr.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UndoChoice(ctx, env, "here", Options{LogDir: env, Now: now, Run: run}); err != nil || state != "bad:back" {
		t.Errorf("undo: %v, state %q", err, state)
	}

	// The charter is read again at run time.
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(strings.Replace(readFile(t, filepath.Join(env, "CHARTER.md")), "| model_fixes | approve |\n", "", 1)), 0o640)
	pr3 := *got
	if _, err := pr3.Run(ctx, env, "here", Options{LogDir: env, Now: now, Run: run}); err == nil {
		t.Error("a choice ran although the charter no longer allows it")
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The Python fix runs as the person, on the computer itself: a plan for this
// computer goes ahead, one for another host does not even where the charter
// allows fixes over SSH, and a model may not choose it.
// A fix that installs an update from a program's maker takes one press, like
// winget's; one that removes something asks first.
func TestAsksFirst(t *testing.T) {
	step := func(kind, target string) *Plan { return &Plan{Steps: []Step{{Kind: kind, Target: target}}} }
	for _, one := range []*Plan{step("node-line", "24"), step("control", "program-updates"), step("service-disable", "svc")} {
		if one.AsksFirst() {
			t.Errorf("%s asks first", one.Steps[0].Kind)
		}
	}
	if !step("python-line", "3.12").AsksFirst() {
		t.Error("removing the old Python takes one press")
	}
}

func TestPlanAsYou(t *testing.T) {
	py := func(host string) assess.Finding {
		return assess.Finding{Key: "programs/" + host + "/python-3.12", Host: host, Severity: "medium", Title: "Python 3.12 on " + host,
			Fixes: []assess.Fix{{Kind: "python-line", Target: "3.12"}}}
	}
	mixed := assess.Finding{Key: "programs/here/mixed", Host: "here", Severity: "medium", Title: "mixed",
		Fixes: []assess.Fix{{Kind: "python-line", Target: "3.12"}, {Kind: "control", Target: "program-updates"}}}
	env := environment(t, "| auto_actions | approve |\n| remote_fixes | ssh |\n", py("here"), py("there"), mixed)
	p, err := For(env, "programs/here/python-3.12", "here")
	if err != nil || p.Blocked != "" || !p.AsYou || !p.Local || len(p.Steps) != 1 || p.Minutes() != 20 {
		t.Fatalf("local: %v %+v", err, p)
	}
	if d := p.Describe(); !strings.Contains(d, "runs as you, without administrator rights") || strings.Contains(d, "Nothing is deleted") || strings.Contains(d, "-undo") {
		t.Errorf("describe:\n%s", d)
	}
	if p, _ := For(env, "programs/there/python-3.12", "here"); !p.AsYou || !strings.Contains(p.Blocked, "on there itself") {
		t.Errorf("another host: %+v", p)
	}
	if p, _ := For(env, "programs/here/mixed", "here"); !strings.Contains(p.Blocked, "mixes fixes") {
		t.Errorf("mixed: %q", p.Blocked)
	}
	if err := p.checkChoice(env, "python-line", "3.12", now); err == nil || !strings.Contains(err.Error(), "presses Fix this") {
		t.Errorf("a model may choose it: %v", err)
	}
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now, Run: func(context.Context, string, string) (string, error) {
		t.Error("undo ran a command")
		return "", nil
	}}); len(lines) != 1 || !strings.Contains(lines[0], "cannot undo") {
		t.Errorf("undo: %v", lines)
	}
}

// What a person reads before agreeing is in words: no command, what each
// updater will touch (Chocolatey all it installed), and that an update or a
// protection switched on is not undone. The commands are there on request.
func TestDescribeInWords(t *testing.T) {
	libs := assess.Finding{Key: "built/here/modules", Host: "here", Severity: "medium", Title: "libraries",
		Fixes: []assess.Fix{{Kind: "control", Target: "program-updates"}, {Kind: "control", Target: "maker-updates"}, {Kind: "control", Target: "choco-updates"}}}
	fw := assess.Finding{Key: "firewall/here/off", Host: "here", Severity: "high", Title: "firewall",
		Fixes: []assess.Fix{{Kind: "control", Target: "firewall-on"}, {Kind: "control", Target: "firewall-inbound"}}}
	env := environment(t, "| auto_actions | approve |\n", libs, fw, svc("here"))

	p, err := For(env, "built/here/modules", "here")
	if err != nil || len(p.Steps) != 3 {
		t.Fatalf("plan: %v %+v", err, p)
	}
	d := p.Describe()
	for _, bad := range []string{"runs:", "$w", "upgrade all", "Get-AppxPackage", "can be undone", "Nothing is deleted"} {
		if strings.Contains(d, bad) {
			t.Errorf("the description has %q:\n%s", bad, d)
		}
	}
	for _, want := range []string{"every program it installed, not only the ones this finding names", "An update, once installed, stays"} {
		if !strings.Contains(d, want) {
			t.Errorf("the description lacks %q:\n%s", want, d)
		}
	}
	if c := p.Commands(); !strings.Contains(c, "upgrade all") || !strings.Contains(c, "3. ") {
		t.Errorf("commands:\n%s", c)
	}

	// The firewall can be put back as it was, and it says how.
	p, _ = For(env, "firewall/here/off", "here")
	if d := p.Describe(); !strings.Contains(d, "only for the network types it was off for before") || !strings.Contains(d, "-undo -key firewall/here/off") {
		t.Errorf("firewall:\n%s", d)
	}
	// A targeted fix can be, and says how; its target is passed apart from
	// its command.
	p, _ = For(env, "events/here/service-path", "here")
	if d := p.Describe(); !strings.Contains(d, "Nothing is deleted") || !strings.Contains(d, "-undo -key events/here/service-path") {
		t.Errorf("service:\n%s", d)
	}
	if c := p.Commands(); !strings.Contains(c, "$env:WHITEHAT_TARGET = 'Odd Service'; ") {
		t.Errorf("service commands:\n%s", c)
	}
}

// A fix that worked takes its finding away; undoing it then goes by the
// newest earlier assessment that had the finding.
func TestForUndoAfterTheFindingIsGone(t *testing.T) {
	env := environment(t, "| auto_actions | approve |\n", svc("here"))
	later := map[string]any{"generated_at": now.Add(time.Hour), "findings": []assess.Finding{{Key: "banner/here", Host: "here", Severity: "info", Title: "no banner"}}}
	earlier := map[string]any{"generated_at": now, "findings": []assess.Finding{svc("here")}}
	b, _ := json.Marshal(earlier)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), b, 0o640)
	b, _ = json.Marshal(later)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1300Z-findings.json"), b, 0o640)
	if _, err := For(env, "events/here/service-path", "here"); err == nil {
		t.Fatal("the newest assessment still has it")
	}
	p, err := ForUndo(env, "events/here/service-path", "here")
	if err != nil || len(p.Steps) != 1 || p.Steps[0].Target != "Odd Service" {
		t.Fatalf("%v %+v", err, p)
	}
	if _, err := ForUndo(env, "events/here/never", "here"); err == nil || !strings.Contains(err.Error(), "no assessment has") {
		t.Errorf("a finding no assessment had: %v", err)
	}
}
