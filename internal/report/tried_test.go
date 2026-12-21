package report

import (
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/charter"
)

// The finding on the overview says what whitehat's own tries to fix it came
// to, and what the fix answered; nothing when it has not tried.
func TestTriedWords(t *testing.T) {
	at := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	f := assess.Finding{Host: "pc1", Key: "events/pc1/x"}
	if s := triedWords(agent.Tries{}, f, true); s != "" {
		t.Errorf("not tried: %q", s)
	}
	tries := agent.Tries{}
	tries.Tried("pc1", f.Key, at, "[could not be checked] A service: could not be checked: access denied")
	s := triedWords(tries, f, true)
	for _, want := range []string{"once", "2026-12-20 10:00 UTC", "tries again later", "The fix answered: [could not be checked] A service"} {
		if !strings.Contains(s, want) {
			t.Errorf("once: %q lacks %q", s, want)
		}
	}
	// Once the charter no longer lets it, the finding does not promise a next try.
	if s := triedWords(tries, f, false); strings.Contains(s, "tries again later") || !strings.Contains(s, "no longer lets it") {
		t.Errorf("not allowed any more: %q", s)
	}
	tries.Tried("pc1", f.Key, at.Add(time.Hour), "")
	tries.Tried("pc1", f.Key, at.Add(2*time.Hour), "")
	s = triedWords(tries, f, true)
	for _, want := range []string{"3 times", "stopped trying", "was not kept"} {
		if !strings.Contains(s, want) {
			t.Errorf("stuck: %q lacks %q", s, want)
		}
	}
	if s := triedWords(tries, assess.Finding{Host: "pc2", Key: f.Key}, true); s != "" {
		t.Errorf("another host's finding: %q", s)
	}
}

// Whether whitehat still tries a finding's fix by itself follows the charter.
func TestTriesAlone(t *testing.T) {
	c := &charter.Charter{}
	here := assess.Finding{Host: "pc1", Key: "events/pc1/x"}
	away := assess.Finding{Host: "pc2", Key: "events/pc2/x"}
	port := assess.Finding{Host: "pc1", Key: "unused/pc1/port-tcp-8081"}
	if triesAlone(nil, "pc1", here) || triesAlone(c, "pc1", here) || triesAlone(c, "pc1", port) {
		t.Error("tries without the rule")
	}
	c.Rules.AutoActions, c.Rules.FindingFixes = "safe", "alone"
	if !triesAlone(c, "pc1", here) || triesAlone(c, "pc1", away) {
		t.Error("finding_fixes: alone, this computer only")
	}
	c.Rules.RemoteFixes = "alone"
	if !triesAlone(c, "pc1", away) {
		t.Error("remote_fixes: alone")
	}
	c.Rules.FindingFixes, c.Rules.UnusedPorts = "off", "close"
	if !triesAlone(c, "pc1", port) || triesAlone(c, "pc1", here) || triesAlone(c, "pc2", port) {
		t.Error("unused_ports: close")
	}
}
