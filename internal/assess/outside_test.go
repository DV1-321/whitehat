package assess

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/scan"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// Ports that answered a scan and are not in the charter become one finding per
// host; ports the charter lists do not.
func TestOutsideView(t *testing.T) {
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	if err != nil {
		t.Fatal(err)
	}
	sc := &scan.Scan{Schema: scan.Schema, Scanner: "lab\n## x", StartedAt: Now.Add(-time.Hour), Nmap: scan.Tool{Version: "7.95"},
		Targets: []scan.Target{
			{Host: "pvebox", Address: "192.168.1.10", Scope: "lan", Open: []int{22, 8006, 5900, 9999}, Filtered: 996},
			{Host: "winbox", Address: "192.168.1.20", Scope: "lan", Error: "timed out"},
		}}
	r := Run(Input{Charter: c, Snapshots: snaps, Scan: sc, Feeds: fixtureFeeds(t), Now: Now})
	f := find(t, r, "outside/pvebox")
	if strings.Contains(f.Detail, "8006/tcp") || strings.Contains(f.Detail, "22/tcp") || !strings.Contains(f.Detail, "9999/tcp") || !strings.Contains(f.Detail, "VNC") {
		t.Errorf("detail:\n%s", f.Detail)
	}
	if f.Severity != "critical" { // VNC is high, raised on a critical host
		t.Errorf("severity = %s", f.Severity)
	}
	if strings.Contains(f.Title+f.Detail, "\n## x") {
		t.Error("the scanner name was not cleaned")
	}
	if c := checkOf(t, r, "winbox", "outside view"); c.Status != "skip" || !strings.Contains(c.Note, "timed out") {
		t.Errorf("winbox check = %s (%s)", c.Status, c.Note)
	}
	absent(t, r, "outside/winbox")

	// An old scan says nothing about today.
	sc.StartedAt = Now.AddDate(0, 0, -60)
	r = Run(Input{Charter: c, Snapshots: snaps, Scan: sc, Feeds: fixtureFeeds(t), Now: Now})
	absent(t, r, "outside/pvebox")
	if c := checkOf(t, r, "pvebox", "outside view"); c.Status != "skip" {
		t.Errorf("old scan check = %s", c.Status)
	}
}
