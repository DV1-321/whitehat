package fix

import (
	"strings"
	"testing"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
)

// Only the owner's "I expect this", on the evidence the finding still rests
// on, keeps whitehat from switching a protection of this computer back on.
func TestLeave(t *testing.T) {
	fw := func(host string, ev ...string) assess.Finding {
		return assess.Finding{Key: "firewall/" + host, Host: host, Severity: "high", Title: "firewall off", Evidence: ev,
			Fixes: []assess.Fix{{Kind: "control", Target: "firewall-on"}, {Kind: "control", Target: "firewall-inbound"}}}
	}
	uac := assess.Finding{Key: "security-center/here", Host: "here", Severity: "high", Title: "UAC off", Evidence: []string{"uac"},
		Fixes: []assess.Fix{{Kind: "control", Target: "uac-on"}}}
	av := assess.Finding{Key: "antivirus/here", Host: "here", Severity: "high", Title: "AV off", Evidence: []string{"new"},
		Fixes: []assess.Fix{{Kind: "control", Target: "defender-realtime"}}}
	env := environment(t, "| auto_actions | safe |\n", fw("here", "Public"), fw("there", "Public"), uac, av, svc("here"))

	if got := Leave(env, "here", true); len(got) != 0 {
		t.Errorf("nothing was decided: %v", got)
	}
	add := func(key, host, verdict string, ev ...string) {
		t.Helper()
		if _, err := decide.Add(env, decide.Decision{Key: key, Host: host, Verdict: verdict, Evidence: ev}, now); err != nil {
			t.Fatal(err)
		}
	}
	add("firewall/here", "here", "expected", "Public")
	add("firewall/there", "there", "expected", "Public")   // another host
	add("security-center/here", "here", "expected", "uac") // then taken back
	add("security-center/here", "here", "unexpected", "uac")
	add("antivirus/here", "here", "expected", "old")    // other evidence
	add("events/here/service-path", "here", "expected") // offers no control

	got := Leave(env, "here", true)
	if len(got) != 2 || !strings.Contains(got["firewall-on"], "you recorded on 2026-12-02") || got["firewall-inbound"] == "" {
		t.Errorf("leave: %v", got)
	}
	if got := Leave(env, "", true); len(got) != 0 {
		t.Errorf("no local host: %v", got)
	}
	if got := Leave(t.TempDir(), "here", true); len(got) != 0 {
		t.Errorf("no assessment: %v", got)
	}
}

// "I expect this" on a finding that winget covers only in part (a library
// still inside a maker's newest build) accepts what is left; it does not stop
// the daily updates of every program. A protection offered for part of a
// finding is still left alone.
func TestLeaveKeepsUpdates(t *testing.T) {
	libs := assess.Finding{Key: "built/here/modules", Host: "here", Severity: "medium", Title: "libraries inside", Evidence: []string{"built"},
		Fixes: []assess.Fix{{Kind: "control", Target: "program-updates"}}, FixesPartial: true}
	sc := assess.Finding{Key: "windows/here/security-center", Host: "here", Severity: "high", Title: "Windows Security reports problems", Evidence: []string{"sc"},
		Fixes: []assess.Fix{{Kind: "control", Target: "firewall-on"}}, FixesPartial: true}
	env := environment(t, "| auto_actions | safe |\n", libs, sc)
	for _, k := range []string{libs.Key, sc.Key} {
		ev := map[string]string{libs.Key: "built", sc.Key: "sc"}[k]
		if _, err := decide.Add(env, decide.Decision{Key: k, Host: "here", Verdict: "expected", Evidence: []string{ev}}, now); err != nil {
			t.Fatal(err)
		}
	}
	got := Leave(env, "here", true)
	if len(got) != 1 || got["firewall-on"] == "" || got["program-updates"] != "" {
		t.Errorf("leave: %v", got)
	}
}
