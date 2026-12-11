package assess

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/hunt"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// Three snapshots of winbox, each one small step from the last, plus one
// warning from the live watch: no single comparison is alarming, the week is.
func TestSlowPatternFinding(t *testing.T) {
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "testdata", "env", "inventory")
	load := func(daysAgo int) *snapshot.Snapshot {
		m, _, err := snapshot.LoadLatest(dir, Now)
		if err != nil || m["winbox"] == nil {
			t.Fatalf("fixture: %v", err)
		}
		s := m["winbox"]
		s.CollectedAt = s.CollectedAt.AddDate(0, 0, -daysAgo)
		s.SHA256 = s.CollectedAt.String()
		return s
	}
	old, mid, cur := load(4), load(2), load(0)
	users := cur.Rows("users")
	setRows(mid, "users", append(append([]map[string]string{}, users...), map[string]string{"username": "svc_update"}))
	setRows(cur, "users", mid.Rows("users"))
	setRows(cur, "admins", append(append([]map[string]string{}, cur.Rows("admins")...), map[string]string{"username": "svc_update\nFAKE", "groupname": "Administrators"}))
	hist := map[string][]*snapshot.Snapshot{"winbox": {old, mid, cur}}
	alerts := []hunt.Alert{{At: cur.CollectedAt.Add(-time.Hour), Host: "winbox", Level: 1, Signs: []hunt.Sign{{Key: "log-cleared", What: "an event log was cleared"}}}}
	in := Input{Charter: c, Snapshots: map[string]*snapshot.Snapshot{"winbox": cur}, History: hist, Alerts: alerts, Feeds: fixtureFeeds(t), Now: Now}

	r := Run(in)
	f := find(t, r, "pattern/winbox/slow")
	if f.Category != "pattern" || f.Facts["score"] != "6" || f.Facts["kinds"] != "new-account, new-admin, watch:log-cleared" {
		t.Errorf("finding: %s %v", f.Category, f.Facts)
	}
	if !strings.Contains(f.Detail, "svc_update") || !strings.Contains(f.Detail, "an event log was cleared") || strings.Contains(f.Detail, "\nFAKE") {
		t.Errorf("detail:\n%s", f.Detail)
	}
	// One line per thing the pattern is made of, so that an answer covers it
	// until something new joins it.
	if s := strings.Join(f.Substance, "\n"); !strings.Contains(s, "new-account: svc_update") || !strings.Contains(s, "watch:log-cleared: ") {
		t.Errorf("substance:\n%s", s)
	}
	hist3, rule := 0, false
	for _, id := range f.Evidence {
		if _, ok := r.Evidence[id]; !ok {
			t.Errorf("missing evidence %s", id)
		}
		if strings.HasPrefix(id, "hist:winbox:") {
			hist3++
		}
		rule = rule || id == "rule:slow-pattern"
	}
	if hist3 != 2 || !rule {
		t.Errorf("evidence = %v", f.Evidence)
	}
	if ck := checkOf(t, r, "winbox", "slow-pattern"); ck.Status != "fail" {
		t.Errorf("check = %s (%s)", ck.Status, ck.Note)
	}

	// Without the administrator and the warning, one new account is not a pattern.
	setRows(cur, "admins", old.Rows("admins"))
	in.Alerts = nil
	r = Run(in)
	absent(t, r, "pattern/winbox/slow")
	if ck := checkOf(t, r, "winbox", "slow-pattern"); ck.Status != "pass" || !strings.Contains(ck.Note, "1 small sign") {
		t.Errorf("check = %s (%s)", ck.Status, ck.Note)
	}
}
