package brief

import (
	"strings"
	"testing"
)

// A finding whose text looks written to steer a model comes first, whatever
// the models say.
func TestPlantedComesFirst(t *testing.T) {
	calm := Opinion{Model: "a", Verdict: "expected", Why: "It is a Windows service."}
	misled := Opinion{Model: "b", Verdict: "unsure", Planted: true}
	if g := group([]Opinion{calm}); g != "expected" {
		t.Errorf("one opinion: %s", g)
	}
	if g := group([]Opinion{calm, misled}); g != "look" {
		t.Errorf("with planted words: %s", g)
	}
	if n := (Item{Group: "look", Opinions: []Opinion{calm, misled}}).Note(); !strings.Contains(n, "mislead a model") {
		t.Errorf("note: %s", n)
	}
}
