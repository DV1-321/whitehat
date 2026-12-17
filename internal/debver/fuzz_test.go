package debver

import "testing"

// A package is not newer than one that is newer than it: an update that is
// missing cannot be hidden by the order the two are compared in.
func FuzzCompare(f *testing.F) {
	for _, p := range [][2]string{{"1:2.3-4", "2.3-5"}, {"1.0~rc1", "1.0"}, {"1.0+deb12u1", "1.0"}, {"0", "00"}, {"", "-"}, {"9999999999999999999999:1", "1"}} {
		f.Add(p[0], p[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		if Compare(a, a) != 0 || Compare(a, b) != -Compare(b, a) {
			t.Fatalf("%q and %q: %d and %d", a, b, Compare(a, b), Compare(b, a))
		}
	})
}
