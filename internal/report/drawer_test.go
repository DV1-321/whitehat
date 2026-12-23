package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
)

// Every row that opens a drawer leads to one drawer, and every drawer leads
// back to its row: the page has no script that could put a broken one right.
func TestDrawers(t *testing.T) {
	findings := []assess.Finding{
		{Key: "windows/pc one/updates", Host: "pc one", Severity: "critical", Title: "Updates are missing", Detail: strings.Repeat("A long description. ", 40), Recommendation: "Install them."},
		{Key: `change/pc one/users/o'brien "x" #1`, Host: "pc one", Severity: "medium", Title: "A new account", Detail: "Short.", Recommendation: "Look at it."},
		{Key: "firewall/laptop/off", Host: "laptop", Severity: "high", Title: "The firewall is off", Detail: "Short.", Recommendation: "Switch it on."},
	}
	env := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	b, _ := json.Marshal(pastRun{Environment: "lab", At: now, Findings: findings})
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-01T1200Z-findings.json"), b, 0o640)

	idRe := regexp.MustCompile(` id="([^"]+)"`)
	hrefRe := regexp.MustCompile(` href="#([^"]+)"`)
	for name, live := range map[string]*Live{"plain": {CanFix: true}, "developer": {CanFix: true, Dev: true}, "file": nil} {
		raw, err := DashboardHTML(env, now, live)
		if err != nil {
			t.Fatal(err)
		}
		page := string(raw)
		ids := map[string]int{}
		for _, m := range idRe.FindAllStringSubmatch(page, -1) {
			ids[m[1]]++
		}
		for id, n := range ids {
			if n != 1 {
				t.Errorf("%s: %d parts of the page are named %q", name, n, id)
			}
		}
		for _, m := range hrefRe.FindAllStringSubmatch(page, -1) {
			if ids[m[1]] == 0 && m[1] != "top" {
				t.Errorf("%s: a link leads to %q, which is not on the page", name, m[1])
			}
		}
		// Each finding has its row, its drawer and the way back.
		for _, f := range findings {
			ref := drawerRef(f.Key)
			for _, want := range []string{`<a class="item" id="i-` + ref + `" href="#` + ref + `">`, `<div class="drawer" id="` + ref + `">`, `<a class="btn x" href="#i-` + ref + `">Close</a>`} {
				if !strings.Contains(page, want) {
					t.Errorf("%s: %s: page lacks %s", name, f.Key, want)
				}
			}
		}
		// What is urgent leads from the first page straight to its drawer.
		if !strings.Contains(page, `<a class="card item first" href="#`+drawerRef(findings[0].Key)+`">`) {
			t.Errorf("%s: the critical finding is not offered first, or does not lead to its drawer", name)
		}
		// A long description is cut in the plain view only by the style
		// sheet: all of it is in the page, and a tick box shows it.
		if strings.Count(page, `<p class="text clamp">`) != 1 || !strings.Contains(page, strings.Repeat("A long description. ", 40)) {
			t.Errorf("%s: the long description is not all there, or a short one is cut", name)
		}
		want := map[string]string{"plain": `<body class="simple">`, "developer": `<body class="dev">`, "file": `<body class="static">`}[name]
		if !strings.Contains(page, want) {
			t.Errorf("%s: page lacks %s", name, want)
		}
		// The file has no script; the live page has one, its own.
		if n := strings.Count(page, "<script"); name == "file" && n != 0 || name != "file" && (n != 1 || !strings.Contains(page, `<script src="/live.js"`)) {
			t.Errorf("%s: %d scripts in the page", name, n)
		}
	}
}

func TestDrawerRef(t *testing.T) {
	seen := map[string]string{}
	for _, key := range []string{"a/b/c", "a/b/d", "a/b c/d", `a/"b"/c`, "a/b/c#d", ""} {
		ref := drawerRef(key)
		if !regexp.MustCompile(`^d[0-9a-f]{12}$`).MatchString(ref) || ref != drawerRef(key) {
			t.Errorf("%q: %q", key, ref)
		}
		if other, ok := seen[ref]; ok {
			t.Errorf("%q and %q share %q", key, other, ref)
		}
		seen[ref] = key
	}
}
