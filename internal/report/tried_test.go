package report

import (
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
)

// The finding on the overview says what whitehat's own tries to fix it came
// to, and what the fix answered; nothing when it has not tried.
func TestTriedWords(t *testing.T) {
	at := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	f := assess.Finding{Host: "pc1", Key: "events/pc1/x"}
	if s := triedWords(agent.Tries{}, f); s != "" {
		t.Errorf("not tried: %q", s)
	}
	tries := agent.Tries{}
	tries.Tried("pc1", f.Key, at, "[could not be checked] A service: could not be checked: access denied")
	s := triedWords(tries, f)
	for _, want := range []string{"once", "2026-12-20 10:00 UTC", "tries again later", "The fix answered: [could not be checked] A service"} {
		if !strings.Contains(s, want) {
			t.Errorf("once: %q lacks %q", s, want)
		}
	}
	tries.Tried("pc1", f.Key, at.Add(time.Hour), "")
	tries.Tried("pc1", f.Key, at.Add(2*time.Hour), "")
	s = triedWords(tries, f)
	for _, want := range []string{"3 times", "stopped trying", "was not kept"} {
		if !strings.Contains(s, want) {
			t.Errorf("stuck: %q lacks %q", s, want)
		}
	}
	if s := triedWords(tries, assess.Finding{Host: "pc2", Key: f.Key}); s != "" {
		t.Errorf("another host's finding: %q", s)
	}
}
