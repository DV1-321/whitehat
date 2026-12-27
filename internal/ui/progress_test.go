package ui

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/decoy"
	"whitehat/internal/hostname"
	"whitehat/internal/progress"
	"whitehat/internal/remediate"
	"whitehat/internal/wording"
)

// said is what the page says on this system.
func said(windows, other string) string {
	if wording.OS == "windows" {
		return windows
	}
	return other
}

// A fix on this computer: the page asks for Windows' prompt in the
// background, says plainly that it is the person's turn, follows the steps
// the fix reports, and says how it ended.
func TestProgressLocalFix(t *testing.T) {
	name := hostname.Own()
	if name == "" {
		t.Skip("no computer name")
	}
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	charter := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| " + name + " | windows | high |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n"
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(charter), 0o640)
	findings := `{"environment":"lab","generated_at":"2026-12-02T12:00:00Z","findings":[` +
		`{"key":"events/` + name + `/service-path","host":"` + name + `","severity":"high","title":"odd service","fixes":[{"kind":"service-disable","target":"Odd Service"}]}]}`
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), []byte(findings), 0o640)
	key := "events/" + name + "/service-path"

	var elevated [][]string
	refuse := false
	s := &Server{Env: env, Data: "D", Token: "tok", Host: host,
		Run: func(context.Context, []string) (string, error) {
			t.Error("a fix on this computer ran without elevation")
			return "", nil
		},
		Elevate: func(args []string) error {
			elevated = append(elevated, args)
			if refuse {
				return errors.New("cancelled")
			}
			return nil
		},
		Async: func(f func()) { f() }}

	code, _, _ := do(t, s, "POST", "/run/fix-go/"+key, nil)
	if code != http.StatusSeeOther || len(elevated) != 1 || strings.Join(elevated[0], " ") != "fix -env "+env+" -key "+key+" -yes -progress" {
		t.Fatalf("start: %d %v", code, elevated)
	}
	_, page, _ := do(t, s, "GET", "/", nil)
	for _, want := range []string{"Fixing a problem on " + name, "Step 1 of 3: Waiting for you.", "Your turn: " + said("Click Yes on the Windows prompt", "Type your password in the window whitehat was opened from"), `http-equiv="refresh" content="3"`} {
		if !strings.Contains(page, want) {
			t.Errorf("waiting: page lacks %q", want)
		}
	}
	if strings.Contains(page, `action="/run/progress-close"`) {
		t.Error("a running fix can be closed")
	}
	// A second fix waits for the first.
	if _, page, _ := do(t, s, "POST", "/run/fix-go/"+key, nil); !strings.Contains(page, "A fix is still running") || len(elevated) != 1 {
		t.Errorf("a second fix started: %v", elevated)
	}

	// The elevated "whitehat fix" takes up the note and reports its steps.
	tr := progress.Open(env, "odd service", name, key, nil)
	tr.At(progress.Fix, "Fixing on "+name+".")
	tr.Item(0, 2, "Disable the service Odd Service")
	_, page, _ = do(t, s, "GET", "/", nil)
	if !strings.Contains(page, "Step 2 of 3: Fixing.</b> Disable the service Odd Service (1 of 2)") || strings.Contains(page, "Your turn") || !strings.Contains(page, `content="5"`) {
		t.Errorf("fixing: the page does not follow the steps")
	}
	tr.At(progress.Check, "Reading "+name+" again.")
	tr.Log("[fixed] Disable the service Odd Service")
	tr.End(progress.Fixed, "whitehat read "+name+" again and the problem is gone.")
	_, page, _ = do(t, s, "GET", "/", nil)
	if !strings.Contains(page, "<h2>Fixed</h2>") || !strings.Contains(page, "the problem is gone") || !strings.Contains(page, "<summary>Details</summary>") ||
		strings.Contains(page, `http-equiv="refresh"`) || !strings.Contains(page, `action="/run/progress-close"`) {
		t.Errorf("ended: the page does not say how it went")
	}
	// Close takes the bar away.
	if code, _, _ := do(t, s, "POST", "/run/progress-close", nil); code != http.StatusSeeOther {
		t.Errorf("close: %d", code)
	}
	if _, page, _ := do(t, s, "GET", "/", nil); strings.Contains(page, "<progress") {
		t.Error("the bar is still there after Close")
	}

	// The prompt refused: said plainly, and nothing more happens.
	refuse = true
	do(t, s, "POST", "/run/fix-go/"+key, nil)
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, "<h2>Nothing was changed</h2>") || !strings.Contains(page, said("the Windows prompt was refused or closed", "cancelled")) {
		t.Error("a refused prompt is not said")
	}
}

// "Fix all" starts what changes this computer behind one Windows prompt, then
// what reaches the other host here, and both keep one note.
func TestFixAllButton(t *testing.T) {
	name := hostname.Own()
	if name == "" {
		t.Skip("no computer name")
	}
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	charter := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| " + name + " | windows | high | |\n| other | windows | high | me@other.example |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n| remote_fixes | ssh |\n"
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(charter), 0o640)
	finding := func(host, title string) string {
		return `{"key":"events/` + host + `/service-path","host":"` + host + `","severity":"high","title":"` + title + `","fixes":[{"kind":"service-disable","target":"Odd Service"}]}`
	}
	write := func(findings ...string) {
		os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"),
			[]byte(`{"environment":"lab","generated_at":"2026-12-02T12:00:00Z","findings":[`+strings.Join(findings, ",")+`]}`), 0o640)
	}
	var elevated, ran [][]string
	s := &Server{Env: env, Data: "D", Token: "tok", Host: host,
		Run:     func(_ context.Context, args []string) (string, error) { ran = append(ran, args); return "done", nil },
		Elevate: func(args []string) error { elevated = append(elevated, args); return nil },
		Async:   func(f func()) { f() }}

	// One problem alone has its own button.
	write(finding(name, "odd here"))
	if _, page, _ := do(t, s, "GET", "/", nil); strings.Contains(page, "/run/fix-all/go") {
		t.Error("Fix all is offered for one problem")
	}
	write(finding(name, "odd here"), finding("other", "odd there"))
	_, page, _ := do(t, s, "GET", "/", nil)
	for _, want := range []string{`action="/run/fix-all/go#findings"`, "Fix all 2 now", "<li>" + name + ": odd here</li>", "<li>other: odd there</li>", said("Windows asks", "You are asked") + said(" for administrator approval once", " for your password once")} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if code, _, _ := do(t, s, "POST", "/run/fix-all/now", nil); code != http.StatusNotFound {
		t.Errorf("another address was taken: %d", code)
	}
	code, _, _ := do(t, s, "POST", "/run/fix-all/go", nil)
	base := "fix -env " + env + " -data D -all -yes -progress"
	if code != http.StatusSeeOther || len(elevated) != 1 || strings.Join(elevated[0], " ") != base+" -part admin -more" ||
		len(ran) != 1 || strings.Join(ran[0], " ") != base+" -part here" {
		t.Fatalf("start: %d, elevated %v, here %v", code, elevated, ran)
	}
	n, ok := progress.Load(env)
	if !ok || n.Key != "all" || n.Ended.IsZero() || n.Log != "done" {
		t.Errorf("note: %+v", n)
	}
	// While it runs, the page says what it is doing.
	n.Ended, n.Step = time.Time{}, 1
	n.Updated = time.Now().UTC()
	progress.Save(env, n)
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, "Fixing everything whitehat can, on "+name+", other") {
		t.Error("the bar does not say that everything is being fixed")
	}
}

func TestProgressView(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	n := progress.Note{Title: "odd", Host: "h", Steps: []string{progress.Approve, progress.Fix, progress.Check}, Started: now.Add(-5 * time.Minute), Updated: now.Add(-5 * time.Minute), Act: approveText()}
	// The prompt left unanswered for minutes: the bar can be closed.
	if v := progressView(n, now); !v.CanClose || !strings.Contains(v.Act, said("Still waiting for the Windows prompt", "Still waiting for your password")) {
		t.Errorf("unanswered: %+v", v)
	}
	// A fix that went quiet for hours is taken for stopped.
	n.Step, n.Act = 1, ""
	n.Updated = now.Add(-progress.Stale - time.Minute)
	if v := progressView(n, now); v.Running || !v.CanClose || v.Class != "bad" || !strings.Contains(v.Result, "heard nothing") {
		t.Errorf("stopped: %+v", v)
	}
}

// The decoy list is looked over on the page: the first press shows what it
// holds, and "Yes, I set these up" starts "whitehat fix" elevated with the
// SHA-256 of exactly what was shown.
func TestDecoyListButton(t *testing.T) {
	name := hostname.Own()
	if name == "" {
		t.Skip("no computer name")
	}
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	charter := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| " + name + " | windows | high |\n| other | windows | high |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | none |\n"
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(charter), 0o640)
	key := "decoy/" + name + "/list-review"
	findings := `{"environment":"lab","generated_at":"2026-12-02T12:00:00Z","findings":[` +
		`{"key":"` + key + `","host":"` + name + `","severity":"medium","title":"The decoy list waits for you"},` +
		`{"key":"decoy/other/list-review","host":"other","severity":"medium","title":"The decoy list of other waits for you"}]}`
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), []byte(findings), 0o640)
	list := filepath.Join(t.TempDir(), decoy.ListName)
	if _, _, err := decoy.Plant(list, t.TempDir(), time.Now()); err != nil {
		t.Fatal(err)
	}
	_, sum, _ := decoy.Shown(list)

	var elevated [][]string
	s := &Server{Env: env, Data: "D", Token: "tok", Host: host, DecoyList: list,
		Run: func(context.Context, []string) (string, error) {
			t.Error("ran without elevation")
			return "", nil
		},
		Elevate: func(args []string) error { elevated = append(elevated, args); return nil },
		Async:   func(f func()) { f() }}

	// The finding carries Fix this even though the charter says none: keeping
	// the list changes nothing on the computer.
	_, page, _ := do(t, s, "GET", "/", nil)
	if !strings.Contains(page, `action="/run/fix/`+key) {
		t.Error("the decoy finding has no Fix this")
	}
	_, page, _ = do(t, s, "POST", "/run/fix/"+key, nil)
	for _, want := range []string{"The list holds:", "decoy file ", "Did you set these up?", `action="/run/decoy-go/` + sum + `/` + key + `"`, "Yes, I set these up"} {
		if !strings.Contains(page, want) {
			t.Errorf("look: page lacks %q", want)
		}
	}
	if len(elevated) != 0 {
		t.Fatal("looking started something")
	}
	code, _, _ := do(t, s, "POST", "/run/decoy-go/"+sum+"/"+key, nil)
	if code != http.StatusSeeOther || len(elevated) != 1 || strings.Join(elevated[0], " ") != "fix -env "+env+" -key "+key+" -sha "+sum+" -yes -progress" {
		t.Fatalf("keep: %d %v", code, elevated)
	}
	progress.Clear(env)
	// Only a SHA-256 and a key get that far.
	for _, path := range []string{"/run/decoy-go/" + key, "/run/decoy-go/zz/" + key, "/run/decoy-go/" + sum + "/..%2Fx"} {
		if code, _, _ := do(t, s, "POST", path, nil); code != http.StatusNotFound {
			t.Errorf("%s: %d", path, code)
		}
	}
	// Another host's list is looked over on that host.
	_, page, _ = do(t, s, "POST", "/run/fix/decoy/other/list-review", nil)
	if !strings.Contains(page, "can only be looked over on other itself") || strings.Contains(page, "/run/decoy-go/") {
		t.Error("another host's list is offered here")
	}
	_, page, _ = do(t, s, "POST", "/run/decoy-go/"+sum+"/decoy/other/list-review", nil)
	if !strings.Contains(page, "not a decoy list whitehat can keep from this page") || len(elevated) != 1 {
		t.Errorf("another host's list was kept: %v", elevated)
	}

	// Where the charter lets whitehat change things on the other host over
	// SSH, its list is read over that access and shown here, and the press
	// starts "whitehat fix" here, not elevated, with the sum of what was shown.
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(strings.NewReplacer(
		"| host | os | criticality |\n|---|---|---|\n", "| host | os | criticality | ssh |\n|---|---|---|---|\n",
		"| "+name+" | windows | high |", "| "+name+" | windows | high | |",
		"| other | windows | high |", "| other | windows | high | me@other.example |").Replace(charter)+"| remote_fixes | ssh |\n"), 0o640)
	raw, _ := os.ReadFile(list)
	var asked []string
	var ran [][]string
	s.Remote = func(dest string) remediate.Runner {
		return func(_ context.Context, command, target string) (string, error) {
			asked = append(asked, dest+" "+target)
			if command != decoy.RemoteShow {
				t.Error("the page ran something other than the read of the list")
			}
			return "whitehat-decoys: begin\n" + base64.StdEncoding.EncodeToString(raw) + "\nwhitehat-decoys: end\n", nil
		}
	}
	s.Run = func(_ context.Context, args []string) (string, error) { ran = append(ran, args); return "", nil }
	other := "decoy/other/list-review"
	_, page, _ = do(t, s, "POST", "/run/fix/"+other, nil)
	for _, want := range []string{"decoys set up on other", "decoy file ", `action="/run/decoy-go/` + sum + `/` + other + `"`, "The whitehat installed on other keeps it"} {
		if !strings.Contains(page, want) {
			t.Errorf("look at another host: page lacks %q", want)
		}
	}
	if len(asked) != 1 || asked[0] != "me@other.example " || len(ran) != 0 || len(elevated) != 1 {
		t.Fatalf("look at another host: asked %v, ran %v, elevated %v", asked, ran, elevated)
	}
	code, _, _ = do(t, s, "POST", "/run/decoy-go/"+sum+"/"+other, nil)
	if code != http.StatusSeeOther || len(elevated) != 1 || len(ran) != 1 || strings.Join(ran[0], " ") != "fix -env "+env+" -key "+other+" -sha "+sum+" -yes -progress" {
		t.Fatalf("keep on another host: %d ran %v elevated %v", code, ran, elevated)
	}
}

// The Python fix runs as the person: the page starts "whitehat fix" here,
// without Windows' prompt, shows one step, and offers no fix of another
// host's Python, which is changed on that host's own page.
func TestPythonLineButton(t *testing.T) {
	name := hostname.Own()
	if name == "" {
		t.Skip("no computer name")
	}
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	charter := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| " + name + " | windows | high | |\n| other | windows | high | me@10.0.0.2 |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n| remote_fixes | ssh |\n"
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(charter), 0o640)
	key := "programs/" + name + "/python-3.12"
	findings := `{"environment":"lab","generated_at":"2026-12-02T12:00:00Z","findings":[` +
		`{"key":"` + key + `","host":"` + name + `","severity":"medium","title":"Python 3.12 needs to be replaced","fixes":[{"kind":"python-line","target":"3.12"}]},` +
		`{"key":"programs/other/python-3.13","host":"other","severity":"medium","title":"Python 3.13 on other","fixes":[{"kind":"python-line","target":"3.13"}]}]}`
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), []byte(findings), 0o640)

	var ran [][]string
	s := &Server{Env: env, Data: "D", Token: "tok", Host: host,
		Run: func(_ context.Context, args []string) (string, error) {
			ran = append(ran, args)
			return "[fixed] Install the newest Python and remove Python 3.12", nil
		},
		Elevate: func([]string) error {
			t.Error("the Python fix asked for administrator rights")
			return nil
		},
		Async: func(f func()) { f() }}

	_, page, _ := do(t, s, "POST", "/run/fix/"+key, nil)
	for _, want := range []string{"Install the newest Python and remove Python 3.12", "It runs as you, without administrator rights.", "This runs as you and takes a few minutes", `action="/run/fix-go/` + key + `"`} {
		if !strings.Contains(page, want) {
			t.Errorf("confirm: page lacks %q", want)
		}
	}
	if strings.Contains(page, said("Windows will ask for administrator approval", "You will be asked for your password")) || strings.Contains(page, "can be undone with") {
		t.Error("the confirmation promises a prompt or an undo")
	}
	n := progress.Note{}
	s.Async = func(f func()) {
		n, _ = progress.Load(env)
		f()
	}
	code, _, _ := do(t, s, "POST", "/run/fix-go/"+key, nil)
	if code != http.StatusSeeOther || len(ran) != 1 || strings.Join(ran[0], " ") != "fix -env "+env+" -key "+key+" -yes -progress" {
		t.Fatalf("start: %d %v", code, ran)
	}
	if strings.Join(n.Steps, ",") != progress.Fix || n.Act != "" || n.Doing != "Fixing on "+name+"." {
		t.Errorf("note while it runs: %+v", n)
	}
	progress.Clear(env)

	// Another host's Python: only on that host.
	_, page, _ = do(t, s, "POST", "/run/fix/programs/other/python-3.13", nil)
	if !strings.Contains(page, "This fix runs as you, on other itself") || strings.Contains(page, "/run/fix-go/") {
		t.Error("another host's Python is offered here")
	}
	do(t, s, "POST", "/run/fix-go/programs/other/python-3.13", nil)
	if len(ran) != 1 {
		t.Errorf("another host's Python was changed: %v", ran)
	}
}

// The page says how long a step has run next to how long it took before.
func TestStepTime(t *testing.T) {
	at := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	n := progress.Note{Steps: []string{progress.Approve, progress.Check}, Step: 1, Since: at}
	if got := stepTime(n, at.Add(30*time.Second)); got != "" {
		t.Errorf("a step that has just begun and was never timed: %q", got)
	}
	if got := stepTime(n, at.Add(5*time.Minute)); !strings.Contains(got, "5 minutes") || !strings.Contains(got, "not timed") {
		t.Errorf("never timed: %q", got)
	}
	n.Usual = 8 * time.Minute
	if got := stepTime(n, at.Add(5*time.Minute)); !strings.Contains(got, "5 minutes") || !strings.Contains(got, "8 minutes") {
		t.Errorf("timed before: %q", got)
	}
	if got := stepTime(n, at.Add(20*time.Minute)); !strings.Contains(got, "longer than") || !strings.Contains(got, "still working") {
		t.Errorf("a slow run: %q", got)
	}
	n.Step = 0
	if got := stepTime(n, at.Add(5*time.Minute)); got != "" {
		t.Errorf("waiting for the person is not timed: %q", got)
	}
}

// Undo takes one press and one Windows prompt on this computer, goes over SSH
// for another, and the page follows it in words of its own.
func TestUndoButton(t *testing.T) {
	name := hostname.Own()
	if name == "" {
		t.Skip("no computer name")
	}
	admin := t.TempDir()
	d, e, pr, el := remediate.OwnDir, remediate.OwnEnsure, remediate.OwnProblem, remediate.Elevated
	defer func() { remediate.OwnDir, remediate.OwnEnsure, remediate.OwnProblem, remediate.Elevated = d, e, pr, el }()
	remediate.OwnDir, remediate.OwnEnsure = func() string { return admin }, func(string) error { return nil }
	remediate.OwnProblem = func(string) string { return "" }
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| "+name+" | windows | high | |\n| other | windows | high | me@other.example |\n\n"+
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | none |\n| remote_fixes | ssh |\n"), 0o640)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), []byte(`{"environment":"lab","generated_at":"2026-12-02T12:00:00Z","findings":[]}`), 0o640)
	made := func(admin bool, host, service string) {
		remediate.Elevated = func() bool { return admin }
		remediate.LogFix(env, time.Now().UTC().Add(-time.Hour), "service-disable", service, host, "Auto", "fixed", "", remediate.ModeAlone, "")
	}
	made(true, name, "Odd Here")
	made(true, "other", "Odd There")
	made(false, name, "Not Proven")
	id := func(host, service string) string {
		return remediate.Made{Host: host, Kind: "service-disable", Target: service}.ID()
	}
	var elevated, ran [][]string
	s := &Server{Env: env, Data: "D", Token: "tok", Host: host,
		Run:     func(_ context.Context, args []string) (string, error) { ran = append(ran, args); return "done", nil },
		Elevate: func(args []string) error { elevated = append(elevated, args); return nil },
		Async:   func(f func()) { f() }}
	press := func(id string) (int, string) {
		code, page, _ := do(t, s, "POST", "/run/undo/"+id, nil)
		return code, page
	}

	// What names no fix of the log is no button of the page.
	for _, bad := range []string{"x", "0123456789ABCDEF", "..%2f..%2fx", "0123456789abcdef0"} {
		if code, _ := press(bad); code != http.StatusNotFound {
			t.Errorf("%s: %d", bad, code)
		}
	}
	if code, page := press("0123456789abcdef"); code != http.StatusOK || !strings.Contains(page, "may have been taken back already") {
		t.Errorf("a fix that no longer stands: %d", code)
	}
	if code, page := press(id(name, "Not Proven")); code != http.StatusOK || !strings.Contains(page, "only administrators can write") {
		t.Errorf("a fix only the environment folder knows: %d", code)
	}
	if len(elevated)+len(ran) != 0 {
		t.Fatalf("something was started: %v %v", elevated, ran)
	}

	code, _ := press(id(name, "Odd Here"))
	if code != http.StatusSeeOther || len(elevated) != 1 || strings.Join(elevated[0], " ") != "fix -env "+env+" -undo -id "+id(name, "Odd Here")+" -progress" {
		t.Fatalf("on this computer: %d %v", code, elevated)
	}
	_, page, _ := do(t, s, "GET", "/", nil)
	for _, want := range []string{"Taking a fix back on " + name, "Step 1 of 3: Waiting for you.", "Disable the service Odd Here"} {
		if !strings.Contains(page, want) {
			t.Errorf("waiting: page lacks %q", want)
		}
	}
	// Nothing else starts meanwhile, neither a fix nor another undo.
	if _, page := press(id("other", "Odd There")); !strings.Contains(page, "still taking a fix back") || len(ran) != 0 {
		t.Errorf("a second one started: %v", ran)
	}
	tr := progress.Open(env, "", name, progress.UndoKey(id(name, "Odd Here")), nil)
	tr.At(progress.Fix, "Taking it back on "+name+".")
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, "Step 2 of 3: Taking it back.</b>") {
		t.Error("the page does not follow the undo")
	}
	tr.At(progress.Check, "Reading it again.")
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, "Step 3 of 3: Looking at how it is now.</b>") {
		t.Error("the page does not follow the reading")
	}
	tr.End(progress.Undone, "It is as it was before whitehat changed it.")
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, "<h2>Taken back</h2>") || !strings.Contains(page, "as it was before whitehat changed it") {
		t.Error("the page does not say that it was taken back")
	}

	code, _ = press(id("other", "Odd There"))
	if code != http.StatusSeeOther || len(ran) != 1 || strings.Join(ran[0], " ") != "fix -env "+env+" -undo -id "+id("other", "Odd There")+" -progress" || len(elevated) != 1 {
		t.Fatalf("on another host: %d %v", code, ran)
	}
}
