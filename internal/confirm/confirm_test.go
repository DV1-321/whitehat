package confirm

import (
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
)

// The window names each finding as the newest assessment does, says what the
// answer calls it where that differs, and keeps earlier answers about the same
// finding with the newest one.
func TestList(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	latest := []assess.Finding{
		{Key: "defender/pc1/off", Host: "pc1", Severity: "critical", Title: "Microsoft Defender is switched off on pc1"},
		{Key: "ports/pc1/open", Host: "pc1", Severity: "low", Title: "pc1 offers port 8080"},
	}
	waiting := []decide.Decision{
		{Key: "defender/pc1/off", Host: "pc1", Severity: "low", Title: "An old answer", At: at.Add(-time.Hour), Verdict: "expected"},
		{Key: "defender/pc1/off", Host: "pc1", Severity: "low", Title: "A printer driver is old", At: at, Verdict: "expected", Standing: true},
		{Key: "ports/pc1/open", Host: "pc1", Severity: "low", Title: "pc1 offers port 8080", At: at, Verdict: "expected", Note: "my web server"},
		{Key: "gone/pc1/x", Host: "pc1", Title: "Something gone\x1b[2J", At: at, Verdict: "expected"},
	}
	text, n := List(waiting, latest)
	if n != 3 {
		t.Errorf("findings: %d", n)
	}
	for _, want := range []string{
		" 1. [critical] pc1: Microsoft Defender is switched off on pc1  ALWAYS: also when it lists something more\n    the answer itself calls it \"A printer driver is old\"\n",
		" 2. [low] pc1: pc1 offers port 8080\n    answered 2026-12-20 12:30 UTC, with the words \"my web server\"\n",
		" 3. [severity not noted] pc1: Something gone",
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
