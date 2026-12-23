package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
)

// The side bar is one bar: the overview's entries are places in that page,
// and on History and Settings the same entries lead back to them.
func TestSideNav(t *testing.T) {
	home := sideNav("", true, false)
	for _, want := range []string{`<a class="n-home" href="#top">`, `href="#findings"`, `href="#activity"`, `href="#tools"`, `<a class="tech" href="#about">`, `href="/history"`, `href="/settings"`, `action="/view/dev"`} {
		if !strings.Contains(home, want) {
			t.Errorf("the overview's bar lacks %s", want)
		}
	}
	if strings.Contains(home, "aria-current") || strings.Contains(home, `name="from"`) {
		t.Error("the overview's bar marks another page as shown")
	}
	for _, page := range []string{"history", "settings"} {
		bar := string(SideNav(page, false))
		for _, want := range []string{`<a href="/">`, `href="/#findings"`, `href="/#activity"`, `href="/#tools"`, `<a class="cur" aria-current="page" href="/` + page + `">`, `<input type="hidden" name="from" value="` + page + `">`} {
			if !strings.Contains(bar, want) {
				t.Errorf("%s: the bar lacks %s", page, want)
			}
		}
		if strings.Count(bar, `class="cur"`) != 1 || strings.Contains(bar, "Not checked") || strings.Contains(bar, `href="#`) {
			t.Errorf("%s: the bar marks two pages, shows technical detail in the plain view, or leads nowhere: %s", page, bar)
		}
		if dev := string(SideNav(page, true)); !strings.Contains(dev, `href="/#about"`) || !strings.Contains(dev, `action="/view/simple"`) {
			t.Errorf("%s: the bar in developer mode lacks what was not checked, or the way back to the plain view", page)
		}
	}
	// The file on disk has no server behind it.
	file := sideNav("", false, false)
	if strings.Contains(file, "<form") || strings.Contains(file, `href="/`) || !strings.Contains(file, `id="devsw"`) {
		t.Errorf("the file's bar: %s", file)
	}
}

// A message that asks for a press carries the button, and each count on the
// first page leads to the list it counts.
func TestNoticeButtonAndTiles(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	b, _ := json.Marshal(pastRun{Environment: "lab", At: now, Findings: []assess.Finding{{Key: "firewall/laptop/off", Host: "laptop", Severity: "high", Title: "The firewall is off", Detail: "Short.", Recommendation: "Switch it on."}}})
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-01T1200Z-findings.json"), b, 0o640)

	raw, err := DashboardHTML(env, now, &Live{Notice: "Two answers wait.", NoticeAct: &Action{ID: "confirm-answers", Label: "Confirm my answers"}})
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)
	if !strings.Contains(page, `<div class="card notice">Two answers wait.<form method="post" action="/run/confirm-answers"><button>Confirm my answers</button></form></div>`) {
		t.Error("the message does not carry its button")
	}
	if n := strings.Count(page, `<a class="card tile `); n != 5 || strings.Count(page, `" href="#findings"><b>`) != 3 || strings.Count(page, `" href="#activity"><b>`) != 2 {
		t.Errorf("%d counts are links; three should lead to the findings and two to what changed", n)
	}
	// A message without a button stays a message.
	raw, _ = DashboardHTML(env, now, &Live{Notice: "An update was started."})
	if !strings.Contains(string(raw), `<div class="card notice">An update was started.</div>`) {
		t.Error("a message without a button changed")
	}
}
