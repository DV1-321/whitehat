package pdf

import (
	"strings"
	"testing"
)

// A column too narrow for even one letter must not make wrap run for ever.
func TestWrapNarrowerThanALetter(t *testing.T) {
	for _, max := range []float64{0.5, 0, -3} {
		if got := wrap("W W", 10, true, max); len(got) == 0 || len(got) > 4 {
			t.Errorf("wrap at %v: %q", max, got)
		}
	}
	if b := FromMarkdown("|"+strings.Repeat("W|", 40)+"\n|"+strings.Repeat("-|", 40)+"\n|"+strings.Repeat("W|", 40), "t"); len(b) == 0 {
		t.Error("no PDF")
	}
}
