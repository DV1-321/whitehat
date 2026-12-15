package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/remediate"
	"whitehat/internal/snapshot"
)

// A finding whose updaters found nothing newer says so on the page in place
// of Fix this, for a day; one whose updaters did something else keeps Fix
// this, and a finding without a fix needs the owner.
func TestWaitingInPlaceOfFixThis(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 13, 22, 0, 0, 0, time.UTC)
	libs := assess.Finding{Key: "built/h1/modules", Host: "h1", Severity: "medium", Title: "Libraries inside", Recommendation: "Update the programs around them.",
		Fixes: []assess.Fix{{Kind: "control", Target: "program-updates"}, {Kind: "control", Target: "maker-updates"}}, FixesPartial: true}
	versions := assess.Finding{Key: "programs/h1/versions", Host: "h1", Severity: "medium", Title: "Old versions", Recommendation: "Update the old versions with Fix this.",
		Fixes: []assess.Fix{{Kind: "control", Target: "program-updates"}}, FixesPartial: true}
	signs := assess.Finding{Key: "pattern/h1/slow", Host: "h1", Severity: "medium", Title: "Small signs"}
	whole := assess.Finding{Key: "firewall/h1", Host: "h1", Severity: "high", Title: "Firewall off",
		Fixes: []assess.Fix{{Kind: "control", Target: "firewall-on"}}}
	run := pastRun{Environment: "lab", At: now.Add(-10 * time.Minute), Findings: []assess.Finding{libs, versions, signs, whole}}
	b, _ := json.Marshal(run)
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "reports", run.At.Format("2006-01-02T1504Z")+"-findings.json"), b, 0o640)
	os.WriteFile(filepath.Join(env, remediate.LogName), []byte(
		`{"at":"2026-12-13T21:00:00Z","control":"maker-updates","host":"h1","action":"fix","outcome":"stuck","mode":"asked"}`+"\n"+
			`{"at":"2026-12-13T21:47:00Z","control":"program-updates","host":"h1","action":"fix","outcome":"already","mode":"asked"}`+"\n"), 0o640)

	if w := Waiting(env, versions, now); !strings.Contains(w, "2026-12-13 21:47 UTC") || !strings.Contains(w, "nothing newer to install") {
		t.Errorf("versions: %q", w)
	}
	if w := Waiting(env, versions, now.Add(25*time.Hour)); w != "" {
		t.Errorf("a day later: %q", w)
	}
	for _, f := range []assess.Finding{libs, signs, whole} {
		if w := Waiting(env, f, now); w != "" {
			t.Errorf("%s: %q", f.Key, w)
		}
	}
	if s := Stays(env, versions, now); !strings.Contains(s, "waits on the makers") {
		t.Errorf("stays, versions: %q", s)
	}
	if s := Stays(env, signs, now); !strings.Contains(s, "needs you") {
		t.Errorf("stays, signs: %q", s)
	}
	if s := Stays(env, libs, now); s != "" {
		t.Errorf("stays, libraries: %q", s)
	}

	raw, err := DashboardHTML(env, now, &Live{CanFix: true})
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)
	if !strings.Contains(page, "Nothing newer to install yet.") {
		t.Error("the page does not say nothing newer is there to install")
	}
	if n := strings.Count(page, "<button>Fix this</button>"); n != 2 {
		t.Errorf("the page offers Fix this %d times, want 2", n)
	}
	if !strings.Contains(page, `/run/fix/built/h1/modules`) {
		t.Error("the libraries finding lost its Fix this")
	}
	// The waiting finding is out of the open ones, in a list of its own, where
	// the same press is offered as a look for updates.
	list := strings.Index(page, "<h2>Waiting on the maker</h2>")
	if list < 0 || strings.Index(page, "Old versions") < list || !strings.Contains(page, `action="/run/fix/programs/h1/versions#findings"><button>Look for updates again now</button>`) {
		t.Error("the versions finding is not in the list of what waits, with a look for updates")
	}
	if !strings.Contains(page, "0 urgent · 1 to plan") && !strings.Contains(page, "1 urgent · 2 to plan") {
		t.Error("the waiting finding still counts among those to plan")
	}
	// What to do answers with the wait; the steps for when a fixed version is
	// out, which name Fix this, are folded away. Other findings keep theirs.
	wait := strings.Index(page, "<p class=\"text\"><b>Nothing newer to install yet.</b>")
	later := strings.Index(page, `<details class="later"><summary class="muted">Once a fixed version is out</summary><p class="text">Update the old versions with Fix this.</p></details>`)
	if wait < 0 || later < wait {
		t.Error("What to do of the waiting finding does not lead with the wait, or its steps are not folded after it")
	}
	if n := strings.Count(page, `<details class="later">`); n != 1 {
		t.Errorf("%d findings fold their steps away, want 1", n)
	}
	if !strings.Contains(page, `<p><b>What to do</b></p><p class="text">Update the programs around them.</p>`) {
		t.Error("the libraries finding lost its steps")
	}
}

// A finding that also asks a maker itself (node-line) waits only when that
// look found nothing newer too.
func TestWaitingWithMakersOwnInstaller(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 15, 22, 0, 0, 0, time.UTC)
	f := assess.Finding{Key: "programs/h1/versions", Host: "h1", Severity: "medium", Title: "Old versions",
		Fixes: []assess.Fix{{Kind: "control", Target: "program-updates"}, {Kind: "node-line", Target: "24"}}, FixesPartial: true}
	winget := `{"at":"2026-12-15T21:40:00Z","control":"program-updates","host":"h1","action":"fix","outcome":"already","mode":"asked"}` + "\n"
	os.WriteFile(filepath.Join(env, remediate.LogName), []byte(winget), 0o640)
	if w := Waiting(env, f, now); w != "" {
		t.Errorf("nodejs.org was not asked, and yet: %q", w)
	}
	os.WriteFile(filepath.Join(env, remediate.LogName), []byte(winget+
		`{"at":"2026-12-15T21:41:00Z","control":"node-line","target":"24","host":"h1","action":"fix","outcome":"fixed","mode":"asked"}`+"\n"), 0o640)
	if w := Waiting(env, f, now); w != "" {
		t.Errorf("an update was installed, and yet: %q", w)
	}
	os.WriteFile(filepath.Join(env, remediate.LogName), []byte(winget+
		`{"at":"2026-12-15T21:45:00Z","control":"node-line","target":"24","host":"h1","action":"fix","outcome":"already","mode":"asked"}`+"\n"), 0o640)
	if w := Waiting(env, f, now); !strings.Contains(w, "2026-12-15 21:45 UTC") {
		t.Errorf("both looked and found nothing: %q", w)
	}
}

// A finding whose programs all wait on their makers carries no fix. It is
// not one that needs the owner: the page says nothing is out yet in place of
// Draft a fix, and the recheck says it waits.
func TestOnlyWaitingNeedsNobody(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 13, 23, 40, 0, 0, time.UTC)
	waits := assess.Finding{Key: "programs/h1/versions", Host: "h1", Severity: "low", Title: "Python waits",
		Facts: map[string]string{"program_python_3.15.3": assess.FactWaiting}}
	mixed := assess.Finding{Key: "programs/h2/versions", Host: "h2", Severity: "low", Title: "Old lines",
		Facts: map[string]string{"program_python_3.15.3": assess.FactWaiting, "program_java_8u1": "a newer line of releases"}}
	signs := assess.Finding{Key: "pattern/h1/slow", Host: "h1", Severity: "medium", Title: "Small signs"}
	// Used in attacks: it waits on its maker too, and stays among the open
	// ones, because the owner should know.
	attacked := assess.Finding{Key: "programs/h3/versions", Host: "h3", Severity: "high", Title: "Browser waits", KEV: []string{"CVE-2026-0001"},
		Facts: map[string]string{"program_chrome_1.2": assess.FactWaiting}}
	// A finding that names a service the inventory shows running from a
	// temporary folder: the one kind a model has something to pick for.
	svc := assess.Finding{Key: "services/h1/temp", Host: "h1", Severity: "medium", Title: "A service runs from a temporary folder", Detail: "OddUpdater runs from a folder any user can write to."}
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	inv := &snapshot.Snapshot{Schema: snapshot.Schema, Host: "h1", CollectedAt: now.Add(-time.Hour), Platform: "windows", Tables: map[string]snapshot.Table{
		"services": {Source: "osquery", Rows: []map[string]string{{"name": "OddUpdater", "path": `C:\Users\someone\AppData\Local\Temp\odd.exe`}}}}}
	if err := inv.Save(filepath.Join(env, "inventory", "h1-"+inv.CollectedAt.Format("20060102T150405Z")+".json")); err != nil {
		t.Fatal(err)
	}
	run := pastRun{Environment: "lab", At: now.Add(-10 * time.Minute), Findings: []assess.Finding{waits, mixed, signs, attacked, svc}}
	b, _ := json.Marshal(run)
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "reports", run.At.Format("2006-01-02T1504Z")+"-findings.json"), b, 0o640)

	if !assess.OnlyWaiting(waits) {
		t.Error("the Python finding does not count as waiting")
	}
	if assess.OnlyWaiting(mixed) {
		t.Error("a finding with a program on an ended line counts as waiting")
	}
	if assess.OnlyWaiting(signs) {
		t.Error("a finding without programs counts as waiting")
	}
	if w := Waiting(env, waits, now); !strings.Contains(w, "nothing for you to do now") {
		t.Errorf("waiting: %q", w)
	}
	if s := Stays(env, waits, now); !strings.Contains(s, "waits on the makers") {
		t.Errorf("stays, waits: %q", s)
	}
	if s := Stays(env, mixed, now); !strings.Contains(s, "needs you") {
		t.Errorf("stays, mixed: %q", s)
	}

	raw, err := DashboardHTML(env, now, &Live{CanFix: true, CanDraft: true})
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)
	if strings.Contains(page, `/run/propose/programs/h1/versions`) {
		t.Error("the page offers Draft a fix for programs that wait on their makers")
	}
	// Suggest a fix is offered where a model has something to pick from, and
	// nowhere else: the small signs are a question, and say so.
	if !strings.Contains(page, `/run/propose/services/h1/temp`) || strings.Count(page, `action="/run/propose/`) != 1 {
		t.Errorf("Suggest a fix is offered %d times, want once, for the service", strings.Count(page, `action="/run/propose/`))
	}
	if n := strings.Count(page, "it is a question for you"); n != 2 {
		t.Errorf("%d findings say they are a question for the owner, want 2", n)
	}
	if !strings.Contains(page, "Nothing newer to install yet.") {
		t.Error("the page does not say nothing is out yet")
	}
	open, _, _, err := Open(env, now)
	if err != nil {
		t.Fatal(err)
	}
	keys := ""
	for _, f := range open {
		keys += f.Key + " "
	}
	if strings.Contains(keys, "programs/h1/") || !strings.Contains(keys, "programs/h3/") || !strings.Contains(keys, "programs/h2/") {
		t.Errorf("open findings: %s; want the waiting one left out and the one used in attacks kept", keys)
	}
	list := strings.Index(page, "<h2>Waiting on the maker</h2>")
	if list < 0 || strings.Index(page, "Python waits") < list || strings.Index(page, "Browser waits") > list {
		t.Error("the list of what waits does not hold the Python finding alone")
	}
}
