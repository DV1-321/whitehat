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
)

// A finding whose updaters found nothing newer says so on the page in place
// of Fix this, for a day; one whose updaters did something else keeps Fix
// this, and a finding without a fix needs the owner.
func TestWaitingInPlaceOfFixThis(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 13, 22, 0, 0, 0, time.UTC)
	libs := assess.Finding{Key: "built/h1/modules", Host: "h1", Severity: "medium", Title: "Libraries inside",
		Fixes: []assess.Fix{{Kind: "control", Target: "program-updates"}, {Kind: "control", Target: "maker-updates"}}, FixesPartial: true}
	versions := assess.Finding{Key: "programs/h1/versions", Host: "h1", Severity: "medium", Title: "Old versions",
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
	if n := strings.Count(page, `action="/run/fix/`); n != 2 {
		t.Errorf("the page offers Fix this %d times, want 2", n)
	}
	if !strings.Contains(page, `/run/fix/built/h1/modules`) {
		t.Error("the libraries finding lost its Fix this")
	}
	if strings.Contains(page, `/run/fix/programs/h1/versions`) {
		t.Error("the versions finding still offers Fix this")
	}
}
