package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/hostname"
	"whitehat/internal/remediate"
)

// home is the computer the tests run on, by the name whitehat knows it by.
var home = hostname.Own()

// takeLab is an environment of two computers, this one and "there", reached
// over SSH, with these findings and this log.
func takeLab(t *testing.T, findings []string, log ...entry) string {
	t.Helper()
	if home == "" {
		t.Skip("no computer name")
	}
	d, e, pr, el := remediate.OwnDir, remediate.OwnEnsure, remediate.OwnProblem, remediate.Elevated
	t.Cleanup(func() { remediate.OwnDir, remediate.OwnEnsure, remediate.OwnProblem, remediate.Elevated = d, e, pr, el })
	admin := t.TempDir()
	remediate.OwnDir, remediate.OwnEnsure = func() string { return admin }, func(string) error { return nil }
	remediate.OwnProblem = func(string) string { return "" }
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| "+home+" | windows | high | |\n| there | windows | high | me@there.example |\n\n"+
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | safe |\n| finding_fixes | alone |\n| remote_fixes | alone |\n"), 0o640)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T0100Z-findings.json"),
		[]byte(`{"environment":"lab","generated_at":"2026-12-02T01:00:00Z","findings":[`+strings.Join(findings, ",")+`]}`), 0o640)
	// Runs with administrator rights wrote the log; the page has none.
	remediate.Elevated = func() bool { return true }
	for _, x := range log {
		at := time.Date(2026, 12, 2, 2, x.min, 0, 0, time.UTC)
		if x.undone {
			remediate.LogUndo(env, at, x.kind, x.target, x.host, "undone")
		} else {
			remediate.LogFix(env, at, x.kind, x.target, x.host, "Auto", "fixed", "was: Auto", x.mode, "")
		}
	}
	remediate.Elevated = func() bool { return false }
	return env
}

// entry is one line of the log, min minutes after two.
type entry struct {
	min                      int
	kind, target, host, mode string
	undone                   bool
}

func oddFinding(host, service string) string {
	return `{"key":"events/` + host + `/` + strings.ToLower(service) + `","host":"` + host + `","severity":"high","title":"about ` + service + ` on ` + host + `","fixes":[{"kind":"service-disable","target":"` + service + `"}]}`
}

// Every change that stands has its Undo on the live page, whoever asked for
// it and wherever it was made; the file and the phone name the page instead.
func TestTakeBackOnThePage(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	const alone, asked = remediate.ModeAlone, "asked"
	env := takeLab(t, []string{oddFinding(home, "Held")},
		entry{0, "uac-on", "", home, alone, false},
		entry{10, "service-disable", "Asked", home, asked, false},
		entry{20, "service-disable", "Far", "there", alone, false},
		entry{30, "service-disable", "Gone", "elsewhere", asked, false},
		entry{40, "service-disable", "Back", home, alone, false},
		entry{50, "service-disable", "Back", home, asked, true})
	undo := func(kind, target, host string) string {
		return `action="/run/undo/` + remediate.Made{Host: host, Kind: kind, Target: target}.ID() + `#activity"`
	}
	page := func(live *Live) string {
		t.Helper()
		b, err := DashboardHTML(env, now, live)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	p := page(&Live{CanFix: true})
	// By itself: beside what whitehat did, and in the list. Asked: the list.
	for want, n := range map[string]int{undo("control", "uac-on", home): 2, undo("service-disable", "Far", "there"): 2, undo("service-disable", "Asked", home): 1,
		undo("service-disable", "Back", home): 0, undo("service-disable", "Gone", "elsewhere"): 0, `action="/run/undo/`: 5} {
		if got := strings.Count(p, want); got != n {
			t.Errorf("%s: %d times, want %d", want, got, n)
		}
	}
	for _, want := range []string{"3 changes you can undo", "whitehat leaves it that way until you ask for the fix again", "you asked for this", "whitehat did this by itself",
		"Not from here", "It was made on elsewhere, which is not a host of your charter any more.", `<span class="pill note">taken back 2026-12-02</span>`} {
		if !strings.Contains(p, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	for name, p := range map[string]string{"file": page(nil), "phone": func() string {
		b, err := DashboardRemote(env, now, &Remote{Token: func(string, []string) string { return "x" }, Fix: nil})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}()} {
		if strings.Contains(p, "/run/undo/") || !strings.Contains(p, "open whitehat&rsquo;s page on the computer it runs on") {
			t.Errorf("%s: a button that does nothing there, or no word where to go", name)
		}
	}

	// Nothing was changed: no empty section.
	if p := func() string {
		b, err := DashboardHTML(takeLab(t, nil), now, &Live{})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}(); strings.Contains(p, "Take a fix back") {
		t.Error("the list is shown with nothing in it")
	}
}

// A finding whose fix was taken back says so, on whichever of the two
// computers it was, and whitehat neither counts it as to be fixed nor says it
// waits for the owner.
func TestTakenBackFinding(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	env := takeLab(t, []string{oddFinding(home, "One"), oddFinding("there", "Two"), oddFinding("there", "Three")},
		entry{0, "service-disable", "One", home, remediate.ModeAlone, false},
		entry{10, "service-disable", "One", home, "asked", true})
	count := func() agent.State {
		t.Helper()
		s, err := AgentState(env, now)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	page := func() string {
		b, err := DashboardHTML(env, now, &Live{CanFix: true})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if s := count(); s.Fixable != 2 || s.Waiting != 0 || s.Later != 0 {
		t.Errorf("one taken back here: fixable %d, waiting %d, later %d", s.Fixable, s.Waiting, s.Later)
	}
	p := page()
	if n := strings.Count(p, "<b>Taken back.</b> You took whitehat&#39;s fix back on 2026-12-02, so whitehat leaves it that way."); n != 1 {
		t.Errorf("said %d times that the fix was taken back", n)
	}
	if !strings.Contains(p, `action="/run/fix/events/`+home+`/one#findings"`) || !strings.Contains(p, "Fix all 2 now") {
		t.Error("Fix this went away with it, or Fix all still counts it")
	}

	// The whitehat on the other computer said that Two was taken back there.
	agent.NoteReach(env, "there", func(r *agent.Reached) {
		r.Taken = []remediate.Taken{{Kind: "service-disable", Target: "Two", At: now.Add(-2 * time.Hour)}}
	})
	if s := count(); s.Fixable != 1 || s.Waiting != 0 {
		t.Errorf("one taken back there: fixable %d, waiting %d", s.Fixable, s.Waiting)
	}
	if p := page(); strings.Count(p, "whitehat&#39;s fix was taken back on there on 2026-12-02,") != 1 || strings.Contains(p, "Fix all") {
		t.Error("the other computer's finding does not say so, or Fix all still counts it")
	}
	// Asked for again from here since.
	remediate.LogFix(env, now, "service-disable", "Two", "there", "Auto", "failed", "", "asked", "events/there/two")
	if s := count(); s.Fixable != 2 {
		t.Errorf("asked for again: fixable %d", s.Fixable)
	}
}

// An address the live watch blocked by itself is among what there is to take
// back, with the day it ends; once it ended there is nothing to undo.
func TestTakeBackABlock(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	env := takeLab(t, nil)
	remediate.Elevated = func() bool { return true }
	remediate.LogBlock(env, now.Add(-3*time.Hour), "11.2.3.4", home, "it is on a list", remediate.ModeAlone, now.Add(7*24*time.Hour))
	remediate.LogBlock(env, now.Add(-3*time.Hour), "11.2.3.5", home, "it is on a list", remediate.ModeAlone, now.Add(-time.Hour))
	remediate.LogBlockEnded(env, now.Add(-time.Hour), "11.2.3.5", home)
	remediate.Elevated = func() bool { return false }
	b, err := DashboardHTML(env, now, &Live{CanFix: true})
	if err != nil {
		t.Fatal(err)
	}
	p := string(b)
	id := func(a string) string {
		return remediate.Made{Host: home, Kind: remediate.BlockKind, Target: a}.ID()
	}
	if n := strings.Count(p, `action="/run/undo/`+id("11.2.3.4")+`#activity"`); n != 2 {
		t.Errorf("the block that stands has %d Undo buttons, want 2", n)
	}
	for _, want := range []string{"Block 11.2.3.4 at this computer&#39;s firewall", "Block 11.2.3.5 at this computer&#39;s firewall", "ends by itself on 2026-12-09", "1 change you can undo"} {
		if !strings.Contains(p, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(p, id("11.2.3.5")) || strings.Contains(p, "taken back 2026") {
		t.Error("a block whose time was up can be undone, or is called taken back")
	}
}
