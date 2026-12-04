package assess

import (
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// CISA's SSVC decision moves a finding up: a public exploit puts it with the
// ones likely to be attacked soon, exploitation seen puts it with the ones
// used in real attacks. The finding says so and cites the source.
func TestRiskSSVC(t *testing.T) {
	base := labRun(t, nil)
	var pick Finding
	for _, f := range base.Findings {
		if len(f.CVEs) > 0 && len(f.KEV) == 0 && f.Risk != nil && f.Risk.EPSS < base.Charter.Rules.EPSSThreshold {
			pick = f
		}
	}
	if pick.Key == "" {
		t.Skip("the fixtures have no ranked finding with a CVE that is neither exploited nor likely")
	}
	cve := pick.CVEs[0]
	with := func(line string) Finding {
		root := testutil.Root()
		c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
		if err != nil {
			t.Fatal(err)
		}
		snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
		if err != nil {
			t.Fatal(err)
		}
		fd := fixtureFeeds(t)
		if fd.SSVC, err = feeds.ParseSSVCIndex(strings.NewReader("cve,exploitation,automatable,impact\n" + line + "\n")); err != nil {
			t.Fatal(err)
		}
		for _, f := range Run(Input{Charter: c, Snapshots: snaps, Feeds: fd, Now: Now}).Findings {
			if f.Key == pick.Key {
				return f
			}
		}
		t.Fatal("the finding is gone")
		return Finding{}
	}

	poc := with(cve + ",poc,yes,total")
	if poc.Risk == nil || poc.Risk.Exploit != "poc" || !poc.Risk.Automatable || poc.Risk.Exploited {
		t.Fatalf("poc: %+v", poc.Risk)
	}
	if poc.Risk.Order >= pick.Risk.Order && pick.Risk.Order > 1 {
		t.Errorf("a public exploit did not move it up: place %d, was %d", poc.Risk.Order, pick.Risk.Order)
	}
	if why := poc.Risk.Why(); !strings.Contains(why, "a public exploit exists (CISA SSVC)") || !strings.Contains(why, "an attack can be automated") {
		t.Errorf("why: %s", why)
	}
	cited := false
	for _, e := range poc.Evidence {
		cited = cited || e == "ssvc:"+cve
	}
	if !cited {
		t.Errorf("the finding does not cite ssvc:%s: %v", cve, poc.Evidence)
	}

	active := with(cve + ",active,no,partial")
	if active.Risk.Exploit != "active" || active.Risk.Order > poc.Risk.Order {
		t.Errorf("active: %+v, poc was place %d", active.Risk, poc.Risk.Order)
	}
	if !strings.Contains(active.Risk.Why(), "exploitation seen (CISA SSVC)") {
		t.Errorf("why: %s", active.Risk.Why())
	}

	// "none" and a CVE CISA has not looked at change nothing.
	if none := with(cve + ",none,yes,total"); none.Risk.Exploit != "" || none.Risk.Automatable || none.Risk.Order != pick.Risk.Order {
		t.Errorf("none: %+v, was place %d", none.Risk, pick.Risk.Order)
	}
}
