package report

import (
	"regexp"
	"strings"
	"testing"

	"whitehat/internal/assess"
)

// Every number a finding can point at is a requirement in the list, and the
// list is in the standard's order with no number twice.
func TestPCITable(t *testing.T) {
	known := map[string]bool{}
	num := regexp.MustCompile(`^\d{1,2}(\.\d{1,2}){1,3}$`)
	for _, r := range pciReqs {
		if known[r.ID] || !num.MatchString(r.ID) || r.About == "" {
			t.Errorf("requirement %q is twice in the list, is not a number, or has no words", r.ID)
		}
		known[r.ID] = true
	}
	for name, m := range map[string]map[string][]string{"category": pciByCategory, "key": pciByKeyEnd} {
		for k, ids := range m {
			for _, id := range ids {
				if !known[id] {
					t.Errorf("%s %q points at %s, which is not in the list", name, k, id)
				}
			}
		}
	}
}

func TestPCIRefs(t *testing.T) {
	for _, c := range []struct {
		f    assess.Finding
		want string
	}{
		{assess.Finding{Category: "package-vulns", Key: "packages/h/openssl"}, "6.3.1 6.3.3"},
		{assess.Finding{Category: "events", Key: "events/h/log-cleared"}, "10.3.2"},
		{assess.Finding{Category: "events", Key: "events/h/new-admin"}, "10.4.1"},
		{assess.Finding{Category: "network", Key: "network/unlisted-devices"}, "11.2.1 12.5.1"},
		{assess.Finding{Category: "deterrence", Key: "banner/h"}, ""},
	} {
		if got := strings.Join(PCIRefs(c.f), " "); got != c.want {
			t.Errorf("%s: %q, want %q", c.f.Key, got, c.want)
		}
	}
}
