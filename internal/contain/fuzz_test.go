package contain

import "testing"

// An answer of the firewall that was cut short is never taken for a whole one.
func FuzzLook(f *testing.F) {
	f.Add("profile|True|Domain\ngateway|192.0.2.1\nrule|True|Block|Inbound|192.0.2.9|whitehat\ndone")
	f.Add("rule|x\ndone")
	f.Fuzz(func(t *testing.T, out string) {
		facts, err := parseLook(out)
		if err != nil {
			return
		}
		if len(facts.ProfilesOff) > facts.Profiles {
			t.Fatalf("%+v", facts)
		}
		for _, g := range facts.Gateways {
			if !g.Is4() || g.IsUnspecified() {
				t.Fatalf("gateway %v", g)
			}
		}
	})
}

// Whatever nft or iptables prints, a rule counts as a block only in a
// direction, and never with an empty name.
func FuzzUnixListings(f *testing.F) {
	f.Add(iptListing)
	f.Add(`-A WHITEHAT-CONTAIN -s 198.51.100.0/24 -m comment --comment "a \"b\" \\" -j DROP`)
	f.Add(nftTableJSON(nftRuleIn, nftRuleOut))
	f.Add(`{"nftables": [{"rule": {"family": "inet", "table": "whitehat_contain", "chain": "input", "expr": [{"match": {}}, {"drop": 1}]}}]}`)
	f.Fuzz(func(t *testing.T, out string) {
		facts := []Facts{parseIptables(out).facts()}
		if v, err := parseNftTable(out); err == nil {
			facts = append(facts, v.facts())
		}
		for _, f := range facts {
			for _, r := range f.Rules {
				if r.Name == "" || (r.Action == "Block" && r.Direction != "Inbound" && r.Direction != "Outbound") {
					t.Fatalf("%+v", r)
				}
			}
		}
	})
}
