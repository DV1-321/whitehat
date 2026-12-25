package main

import (
	"testing"

	"whitehat/internal/remediate"
)

// A fix that stopped part-way failed, and is still not one that changed
// nothing.
func TestPartDone(t *testing.T) {
	part := []remediate.Result{{State: "failed"}, {State: "failed", Part: true}}
	if !failedAll(part) || !partDone(part) {
		t.Error("a fix that did part is not said as one")
	}
	if partDone([]remediate.Result{{State: "failed"}, {State: "fixed"}}) {
		t.Error("a fix that changed nothing is said to have done part")
	}
}
