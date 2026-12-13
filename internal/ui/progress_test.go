package ui

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/progress"
)

// A fix on this computer: the page asks for Windows' prompt in the
// background, says plainly that it is the person's turn, follows the steps
// the fix reports, and says how it ended.
func TestProgressLocalFix(t *testing.T) {
	self, err := os.Hostname()
	if err != nil || self == "" {
		t.Skip("no computer name")
	}
	name := strings.ToLower(self)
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
	for _, want := range []string{"Fixing a problem on " + name, "Step 1 of 3: Waiting for you.", "Your turn: Click Yes on the Windows prompt", `http-equiv="refresh" content="3;url=/"`} {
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
	if !strings.Contains(page, "Step 2 of 3: Fixing.</b> Disable the service Odd Service (1 of 2)") || strings.Contains(page, "Your turn") || !strings.Contains(page, `content="5;url=/"`) {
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
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, "<h2>Nothing was changed</h2>") || !strings.Contains(page, "the Windows prompt was refused or closed") {
		t.Error("a refused prompt is not said")
	}
}

func TestProgressView(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	n := progress.Note{Title: "odd", Host: "h", Steps: []string{progress.Approve, progress.Fix, progress.Check}, Started: now.Add(-5 * time.Minute), Updated: now.Add(-5 * time.Minute), Act: approveText}
	// The prompt left unanswered for minutes: the bar can be closed.
	if v := progressView(n, now); !v.CanClose || !strings.Contains(v.Act, "Still waiting for the Windows prompt") {
		t.Errorf("unanswered: %+v", v)
	}
	// A fix that went quiet for hours is taken for stopped.
	n.Step, n.Act = 1, ""
	n.Updated = now.Add(-progress.Stale - time.Minute)
	if v := progressView(n, now); v.Running || !v.CanClose || v.Class != "bad" || !strings.Contains(v.Result, "heard nothing") {
		t.Errorf("stopped: %+v", v)
	}
}
