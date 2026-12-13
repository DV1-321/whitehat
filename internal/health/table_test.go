package health_test

import (
	"testing"

	"whitehat/internal/health"
	"whitehat/internal/hunt"
)

// The look-back reads whitehat's own table by a name of its own, because
// health imports it; the two must stay the same.
func TestLookBackReadsThisTable(t *testing.T) {
	if hunt.SelfTable != health.Table {
		t.Errorf("hunt.SelfTable %q, health.Table %q", hunt.SelfTable, health.Table)
	}
}
