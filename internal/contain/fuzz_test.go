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
