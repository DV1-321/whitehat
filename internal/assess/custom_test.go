package assess

import (
	"strings"
	"testing"
	"time"

	"whitehat/internal/rules"
	"whitehat/internal/snapshot"
)

// A check the owner added raises a finding of its own kind, says where it
// came from, and is silent on a host it does not apply to.
func TestCustomRule(t *testing.T) {
	rule := rules.Rule{ID: "odd-watch", Title: "An app with watch in its name is installed", Why: "The owner wanted to hear about apps like this one.",
		Todo: "Decide whether you still use it.", Severity: "medium", OS: "android", Table: "packages",
		Match: []rules.Cond{{Column: "name", Op: "contains", Value: "watch"}}, Author: "model m", Approved: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	if err := rule.Normalize(); err != nil {
		t.Fatal(err)
	}
	other := rule
	other.ID, other.OS = "odd-watch-pc", "windows"
	s := phoneSnap(nil)
	c := phoneRun(t, s).Charter
	r := Run(Input{Charter: c, Snapshots: map[string]*snapshot.Snapshot{"phone1": s}, Rules: []rules.Rule{rule, other}, Now: Now})
	f, ok := keys(r)["custom/phone1/odd-watch"]
	if !ok || len(r.Findings) != 1 {
		t.Fatalf("findings: %+v", r.Findings)
	}
	if f.Severity != "medium" || f.Category != "custom" || len(f.Fixes) != 0 || !strings.Contains(f.Detail, "- name=org.example.watch") ||
		!strings.Contains(f.Detail, "a check you added to whitehat (odd-watch), written by model m and approved by you on 2026-12-01") || f.Recommendation != rule.Todo {
		t.Errorf("finding: %+v", f)
	}
	if e := r.Evidence["rule:custom-odd-watch"]; !strings.Contains(e.Summary, "has a row where name contains \"watch\"") {
		t.Errorf("evidence: %+v", e)
	}
}
