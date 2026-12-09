package ui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/recheck"
)

// The button that reads this computer again starts one fixed elevated
// command, and the page reloads itself while that check runs.
func TestRecheckButton(t *testing.T) {
	self, err := os.Hostname()
	if err != nil || self == "" {
		t.Skip("this computer has no name")
	}
	self = strings.ToLower(self)
	write := func(env, hostName string) {
		os.MkdirAll(filepath.Join(env, "reports"), 0o750)
		charter := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| " + hostName + " | windows | high |\n\n" +
			"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n"
		os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(charter), 0o640)
		os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"),
			[]byte(`{"environment":"lab","generated_at":"2026-12-02T12:00:00Z","findings":[{"key":"firewall/`+hostName+`","host":"`+hostName+`","severity":"high","title":"firewall off"}]}`), 0o640)
	}
	now := time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC)
	var elevated [][]string
	server := func(env string) *Server {
		return &Server{Env: env, Data: "D", Token: "tok", Host: host, Now: func() time.Time { return now },
			Run:     func(context.Context, []string) (string, error) { t.Error("nothing runs unelevated"); return "", nil },
			Elevate: func(args []string) error { elevated = append(elevated, args); return nil }}
	}

	// A computer the charter does not name has nothing of its own to read.
	other := t.TempDir()
	write(other, "not-this-computer")
	if code, page, _ := do(t, server(other), "POST", "/run/recheck", nil); code != 200 || !strings.Contains(page, "not one of the hosts in the charter") || len(elevated) != 0 {
		t.Fatalf("another computer: %d, elevated %v", code, elevated)
	}

	env := t.TempDir()
	write(env, self)
	s := server(env)
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, "Check this computer again") || strings.Contains(page, `http-equiv="refresh"`) {
		t.Fatal("the button is missing, or the page reloads with no check running")
	}
	code, page, _ := do(t, s, "POST", "/run/recheck", nil)
	if code != 200 || len(elevated) != 1 || strings.Join(elevated[0], " ") != "recheck -env "+env+" -data D -pause" || !strings.Contains(page, `http-equiv="refresh"`) {
		t.Fatalf("press: %d, elevated %v", code, elevated)
	}

	// While the check runs the overview says so and loads again by itself; a
	// second press starts no second check.
	recheck.Save(env, recheck.Status{Started: now.Add(-time.Minute), Host: self})
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, "is reading "+self+" again") || !strings.Contains(page, `content="15;url=/"`) {
		t.Error("a running check is not shown, or the page does not reload")
	}
	if do(t, s, "POST", "/run/recheck", nil); len(elevated) != 1 {
		t.Errorf("a second check was started: %v", elevated)
	}
	// When it ended the page says what it found and stops reloading.
	recheck.Save(env, recheck.Status{Started: now.Add(-3 * time.Minute), Ended: now.Add(-time.Minute), Host: self, Gone: []string{"firewall off (high)"}})
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, "1 finding is gone: firewall off (high).") || strings.Contains(page, `http-equiv="refresh"`) {
		t.Error("the result is not shown, or the page still reloads")
	}
	// And later it says nothing more about it.
	now = now.Add(2 * time.Hour)
	if _, page, _ := do(t, s, "GET", "/", nil); strings.Contains(page, "1 finding is gone") {
		t.Error("an old check is still shown")
	}
}
