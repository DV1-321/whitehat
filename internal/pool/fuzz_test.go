package pool

import (
	"encoding/json"
	"strings"
	"testing"
)

// What another member shared is cut down to what can stand, whatever it held,
// and no private word of the owner leaves with a decision.
func FuzzBundle(f *testing.F) {
	f.Add([]byte(`{"schema":"`+Schema+`","member":"ann","at":"2026-12-01T00:00:00Z","profile":{"whitehat":"0.3.1","os":"windows"},"decisions":[{"kind":"kernel/secureboot","verdict":"expected","title":"Secure\nBoot","month":"2026-12"}],"alone":[{"control":"x","fixed":1}]}`), "Secure Boot is off on pc1 of alice")
	f.Fuzz(func(t *testing.T, b []byte, title string) {
		for _, w := range strings.FieldsFunc(strings.ToLower(Generalize(title, []string{"pc1", "alice"})), func(r rune) bool { return !isWord(r) }) {
			if w == "pc1" || w == "alice" {
				t.Fatalf("%q still holds %q", title, w)
			}
		}
		var in Bundle
		if json.Unmarshal(b, &in) != nil {
			return
		}
		out, err := clean(&in, "ann")
		if err != nil {
			return
		}
		if out.Member != "ann" || out.Schema != Schema || len(out.Decisions) > maxShared {
			t.Fatalf("taken: %+v", out)
		}
		for i := range out.Decisions {
			if !validShared(&out.Decisions[i]) {
				t.Fatalf("decision %+v", out.Decisions[i])
			}
		}
		for _, a := range out.Alone {
			if a.Fixed < 0 || a.Fixed > 10000 || a.Failed < 0 || a.Failed > 10000 {
				t.Fatalf("count %+v", a)
			}
		}
	})
}
