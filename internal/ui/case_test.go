package ui

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/incident"
)

// An open case is its own section of the page. A press marks a step or
// closes the case; it writes the case file and starts nothing.
func TestCaseOnThePage(t *testing.T) {
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| there | windows | high |\n"), 0o640)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), []byte(`{"environment":"lab","generated_at":"2026-12-02T12:00:00Z","findings":[]}`), 0o640)
	os.WriteFile(filepath.Join(env, "inventory", "note.txt"), []byte("as it was"), 0o640)
	at := time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC)
	c, err := incident.New("there", "you", []string{"an event log was cleared", "a <b>new</b> administrator account appeared"}, at)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := incident.Hash(env, "inventory/note.txt")
	c.Evidence = []incident.Evidence{e}
	if err := c.Save(env); err != nil {
		t.Fatal(err)
	}
	ran := 0
	s := &Server{Env: env, Data: "D", Token: "tok", Host: host, Now: func() time.Time { return at.Add(time.Hour) },
		Run: func(context.Context, []string) (string, error) { ran++; return "", nil }}
	_, page, _ := do(t, s, "GET", "/", nil)
	for _, want := range []string{"Open cases", "0 of 6 steps are marked", "Take there off the network", "a &lt;b&gt;new&lt;/b&gt; administrator account appeared",
		`action="/run/case/done/` + c.ID + `/accounts#cases"`, `action="/run/case/close/` + c.ID + `#cases"`, `<span class="pill good">unchanged</span> <code>inventory/note.txt</code>`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	note := func(text string) func(*http.Request) {
		return func(r *http.Request) {
			r.Body = http.NoBody
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.PostForm = map[string][]string{"note": {text}}
		}
	}
	code, page, _ := do(t, s, "POST", "/run/case/done/"+c.ID+"/accounts", note("changed\x1b[31m all of them"))
	if code != 200 || !strings.Contains(page, "1 of 6 steps on there") || !strings.Contains(page, "Marked by you") {
		t.Errorf("mark: %d", code)
	}
	got, _ := incident.Find(env, c.ID)
	if !got.IsDone("accounts") || got.Done[0].By != "you" || strings.ContainsRune(got.Done[0].Note, 0x1b) {
		t.Errorf("the case: %+v", got.Done)
	}
	// A step that is not on the list, a case that is not there, a path.
	for _, bad := range []string{"/run/case/done/" + c.ID + "/reboot", "/run/case/done/20261202T1300Z-nowhere/accounts", "/run/case/close/" + c.ID + "/x", "/run/case/open/" + c.ID, "/run/case/done/..%2f..%2fx/accounts"} {
		code, page, _ := do(t, s, "POST", bad, note("x"))
		if code == 200 && !strings.Contains(page, "there is no step") {
			t.Errorf("%s was accepted", bad)
		}
	}
	// The evidence file changes: the page says so.
	os.WriteFile(filepath.Join(env, "inventory", "note.txt"), []byte("changed"), 0o640)
	if _, page, _ = do(t, s, "GET", "/", nil); !strings.Contains(page, `<span class="pill bad">CHANGED</span>`) || !strings.Contains(page, "A file is no longer as it was") {
		t.Error("a changed evidence file is not shown")
	}
	// Closing needs the person's note.
	if _, page, _ = do(t, s, "POST", "/run/case/close/"+c.ID, note("  ")); !strings.Contains(page, "needs a note") {
		t.Error("closed without a note")
	}
	code, page, _ = do(t, s, "POST", "/run/case/close/"+c.ID, note("a false alarm: I cleared the log myself"))
	if code != 200 || !strings.Contains(page, "Closed the case on there") || strings.Contains(page, "Open cases") || !strings.Contains(page, "1 closed case is kept") {
		t.Errorf("close: %d", code)
	}
	if got, _ = incident.Find(env, c.ID); got.Open() || got.Note != "a false alarm: I cleared the log myself" || ran != 0 {
		t.Errorf("after closing: %+v, ran %d", got, ran)
	}
}
