package main

import (
	"testing"

	"whitehat/internal/assess"
	"whitehat/internal/fix"
)

// Only a fix that needs no approval at the computer starts from the page for
// the owner's other devices.
func TestFixableAway(t *testing.T) {
	step := []fix.Step{{Kind: "control"}}
	asks := []fix.Step{{Kind: "none-such"}}
	if fixableAway(&fix.Plan{Steps: asks}) {
		t.Error("a fix that asks first was offered")
	}
	for name, c := range map[string]struct {
		p    *fix.Plan
		want bool
	}{
		"another host":                {&fix.Plan{Steps: step}, true},
		"this computer, as the owner": {&fix.Plan{Steps: step, Local: true, AsYou: true}, true},
		"this computer, elevated":     {&fix.Plan{Steps: step, Local: true}, false},
		"blocked":                     {&fix.Plan{Steps: step, Blocked: "the charter"}, false},
		"no built-in fix":             {&fix.Plan{NoFix: true}, false},
		"the decoy list":              {&fix.Plan{DecoyList: true}, false},
		"no steps":                    {&fix.Plan{}, false},
		"no plan":                     {nil, false},
	} {
		if got := fixableAway(c.p); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// The token stands for the finding and the fixes it named: another finding,
// or the same one naming another fix, has another token.
func TestFixToken(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	f := assess.Finding{Key: "host/a", Fixes: []assess.Fix{{Kind: "program-updates", Target: "x"}}}
	g := f
	g.Fixes = []assess.Fix{{Kind: "program-updates", Target: "y"}}
	h := f
	h.Key = "host/b"
	a := fixToken(secret, f)
	if a == "" || a == fixToken(secret, g) || a == fixToken(secret, h) || a != fixToken(secret, f) {
		t.Fatal("tokens do not tell findings and their fixes apart")
	}
	if a == fixToken([]byte("another secret, as long as it was"), f) {
		t.Fatal("the token does not depend on the secret")
	}
}
