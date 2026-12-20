package agent

import (
	"strings"
	"testing"
	"time"
)

// Ports the internet reached are something to look at, not urgent.
func TestExposedNeed(t *testing.T) {
	now := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	since := now.Add(-5 * time.Hour)
	s := State{Now: now, Env: "env", Exposed: []Exposure{{Host: "pc1", Ports: []OpenPort{{Port: 443, Program: "edgeproxy.exe", Count: 12, Since: since}}}}}
	var got []Need
	for _, n := range Needs(s, true) {
		if n.Kind == "exposed" {
			got = append(got, n)
		}
	}
	if len(got) != 1 || got[0].Host != "pc1" || got[0].Pressing() || got[0].How != "whitehat watch -env env -status" {
		t.Fatalf("needs: %+v", got)
	}
	for _, want := range []string{"Since 2026-12-20 01:00 UTC", "reached pc1 from the internet", "12 on port 443 (edgeproxy.exe)", "So that port is open to the internet", "leaves the list 7 days"} {
		if !strings.Contains(got[0].Text, want) {
			t.Errorf("missing %q in %q", want, got[0].Text)
		}
	}

	s.Exposed[0].Ports = append(s.Exposed[0].Ports, OpenPort{Port: 80, Count: 1, Since: since.Add(-time.Hour)})
	for _, n := range Needs(s, true) {
		if n.Kind == "exposed" && (!strings.Contains(n.Text, "Since 2026-12-20 00:00 UTC") || !strings.Contains(n.Text, ", 1 on port 80.") || !strings.Contains(n.Text, "So those ports are open")) {
			t.Errorf("two ports: %q", n.Text)
		}
	}

	s.Exposed = []Exposure{{Host: "pc1"}}
	for _, n := range Needs(s, true) {
		if n.Kind == "exposed" {
			t.Errorf("no ports, no need: %+v", n)
		}
	}
}
