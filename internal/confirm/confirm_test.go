package confirm

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
)

// The window names each finding as the newest assessment does, says what the
// answer calls it where that differs, keeps earlier answers about the same
// finding with the newest one, and names the kind of each finding in
// whitehat's own words.
func TestList(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	latest := []assess.Finding{
		{Key: "windows/pc1/security-center", Host: "pc1", Severity: "critical", Title: "Microsoft Defender is switched off on pc1"},
		{Key: "outside/pc1/open", Host: "pc1", Severity: "low", Title: "pc1 offers port 8080"},
	}
	waiting := []decide.Decision{
		{Key: "windows/pc1/security-center", Host: "pc1", Severity: "low", Title: "An old answer", At: at.Add(-time.Hour), Verdict: "expected"},
		{Key: "windows/pc1/security-center", Host: "pc1", Severity: "low", Title: "A printer driver is old", At: at, Verdict: "expected", Standing: true},
		{Key: "outside/pc1/open", Host: "pc1", Severity: "low", Title: "pc1 offers port 8080", At: at, Verdict: "expected", Note: "my web server"},
		{Key: "gone/pc1/x", Host: "pc1", Title: "Something gone\x1b[2J", At: at, Verdict: "expected"},
	}
	text, n := List(waiting, latest)
	if n != 3 {
		t.Errorf("findings: %d", n)
	}
	for _, want := range []string{
		" 1. [critical] pc1: Microsoft Defender is switched off on pc1  ALWAYS: also when it lists something more\n    about Windows' updates and protection (whitehat's own words for this kind of finding)\n    the answer itself calls it \"A printer driver is old\"\n",
		" 2. [low] pc1: pc1 offers port 8080\n    about ports that another computer can reach (whitehat's own words for this kind of finding)\n    answered 2026-12-20 12:30 UTC, with the words \"my web server\"\n",
		" 3. [severity not noted] pc1: Something gone",
		"whitehat has no words of its own for this kind of finding (\"gone\")",
		"this finding is not in the newest assessment",
		"and 1 earlier answer(s) about the same findings.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b") {
		t.Errorf("an escape byte came through:\n%q", text)
	}
}

// Every kind of finding whitehat makes has words of its own in the window.
func TestKindsComplete(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "*", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources: %v", err)
	}
	made := []*regexp.Regexp{
		regexp.MustCompile(`Key:\s*(?:fmt\.Sprintf\()?"([a-z][a-z0-9-]*)/`),
		regexp.MustCompile(`"([a-z][a-z0-9-]*)/"\s*\+\s*(?:h\.Name|host|name)\b`),
		regexp.MustCompile(`Sprintf\("([a-z][a-z0-9-]*)/%s/`),
	}
	seen := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || !strings.Contains(filepath.ToSlash(f), "/assess/") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range made {
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				seen++
				if kinds[m[1]] == "" {
					t.Errorf("%s makes findings of the kind %q, which the confirmation window has no words for", filepath.Base(f), m[1])
				}
			}
		}
	}
	if seen < 30 {
		t.Errorf("only %d keys were found in the sources: the patterns above no longer match how keys are made", seen)
	}
}
