package assess

import (
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

func labRun(t *testing.T, change func(snaps map[string]*snapshot.Snapshot)) *Result {
	t.Helper()
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(snaps)
	}
	return Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now})
}

// Devices a host talked to that nobody listed are reported once, with the
// hosts that saw them. Known hosts, group addresses, addresses that are not
// on a local network and rows that are not addresses are left out.
func TestNeighbours(t *testing.T) {
	const key = "network/unlisted-devices"
	r := labRun(t, func(snaps map[string]*snapshot.Snapshot) {
		own := snaps["winbox"].Rows("interface_addresses")[0]["address"]
		setRows(snaps["winbox"], "arp_cache", []map[string]string{
			{"address": "192.168.50.1", "mac": "A4-91-B1-00-00-01"},
			{"address": "192.168.50.77", "mac": "a6:00:00:00:00:02"},
			{"address": "192.168.50.255", "mac": "ff:ff:ff:ff:ff:ff"},
			{"address": "224.0.0.22", "mac": "01:00:5e:00:00:16"},
			{"address": "8.8.8.8", "mac": "a4:91:b1:00:00:03"},
			{"address": own, "mac": "a4:91:b1:00:00:04"},
			{"address": "192.168.50.9\n## Fake", "mac": "a4:91:b1:00:00:05"},
			{"address": "192.168.50.10", "mac": "not a mac"},
		})
		setRows(snaps["pvebox"], "arp_cache", []map[string]string{{"address": "192.168.50.1", "mac": "a4:91:b1:00:00:01"}})
	})
	f, ok := Finding{}, false
	for _, x := range r.Findings {
		if x.Key == key {
			f, ok = x, true
		}
	}
	if !ok {
		t.Fatal("no finding for the unlisted devices")
	}
	if f.Severity != "low" || !strings.HasPrefix(f.Title, "2 devices ") {
		t.Errorf("finding = %s %q", f.Severity, f.Title)
	}
	for _, want := range []string{"192.168.50.1 (hardware address a4:91:b1:00:00:01), seen by ", "192.168.50.77", "made up"} {
		if !strings.Contains(f.Detail, want) {
			t.Errorf("detail lacks %q:\n%s", want, f.Detail)
		}
	}
	for _, not := range []string{"224.0.0.22", "8.8.8.8", "192.168.50.255", "Fake", "192.168.50.10"} {
		if strings.Contains(f.Detail, not) {
			t.Errorf("detail holds %q:\n%s", not, f.Detail)
		}
	}
	if n := strings.Count(f.Detail, "192.168.50.1 ("); n != 1 {
		t.Errorf("the router is listed %d times", n)
	}
	if len(f.Evidence) != 2 {
		t.Errorf("evidence = %v", f.Evidence)
	}

	// A device the charter names by address is known.
	r = labRun(t, func(snaps map[string]*snapshot.Snapshot) {
		setRows(snaps["winbox"], "arp_cache", []map[string]string{})
	})
	for _, x := range r.Findings {
		if x.Key == key {
			t.Error("an empty list made a finding")
		}
	}
	passed := false
	for _, c := range r.Checks {
		if c.Host == "winbox" && c.Name == "other devices" && c.Status == "pass" {
			passed = true
		}
	}
	if !passed {
		t.Error("no passing check for a host whose neighbours are all known")
	}
}

// The order "fix first": used in attacks, then likely to be attacked, then
// by severity; and the places are 1, 2, 3 without a gap.
func TestRiskOrder(t *testing.T) {
	r := labRun(t, nil)
	byOrder := map[int]Finding{}
	for _, f := range r.Findings {
		if f.Risk == nil {
			if len(f.KEV) > 0 {
				t.Errorf("%s is used in attacks and has no place", f.Key)
			}
			continue
		}
		if _, dup := byOrder[f.Risk.Order]; dup || f.Risk.Order < 1 {
			t.Fatalf("place %d is used twice or is not a place", f.Risk.Order)
		}
		byOrder[f.Risk.Order] = f
	}
	if len(byOrder) == 0 {
		t.Fatal("nothing was ranked")
	}
	tier := func(f Finding) int {
		switch {
		case f.Risk.Exploited:
			return 0
		case f.Risk.EPSS >= r.Charter.Rules.EPSSThreshold:
			return 1
		}
		return 2
	}
	sawExploited := false
	for i := 1; i <= len(byOrder); i++ {
		f, ok := byOrder[i]
		if !ok {
			t.Fatalf("no finding has place %d of %d", i, len(byOrder))
		}
		sawExploited = sawExploited || f.Risk.Exploited
		if i > 1 {
			p := byOrder[i-1]
			if tier(p) > tier(f) {
				t.Errorf("place %d (%s) should come before place %d (%s)", i, f.Key, i-1, p.Key)
			}
			if tier(p) == tier(f) && sevRank[p.Severity] < sevRank[f.Severity] {
				t.Errorf("place %d (%s, %s) is worse than place %d (%s, %s)", i, f.Key, f.Severity, i-1, p.Key, p.Severity)
			}
		}
		if tier(f) == 2 && sevRank[f.Severity] < sevRank["medium"] {
			t.Errorf("%s is ranked but is only %s", f.Key, f.Severity)
		}
	}
	if !sawExploited || !byOrder[1].Risk.Exploited {
		t.Errorf("the first place is %s, not a weakness used in attacks", byOrder[1].Key)
	}
	if w := byOrder[1].Risk.Why(); !strings.Contains(w, "used in real attacks") {
		t.Errorf("why = %q", w)
	}
	if got := trim3(0.4237); got != "0.424" {
		t.Errorf("trim3 = %s", got)
	}
}
