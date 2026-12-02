package debver

import "testing"

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.0.1", -1},
		{"1.0~rc1", "1.0", -1},
		{"1.0~rc1", "1.0~rc2", -1},
		{"1.0~~", "1.0~", -1},
		{"1:0.9", "2.0", 1},
		{"0:1.0", "1.0", 0},
		{"1.2-3", "1.2-10", -1},
		{"1.2-3+deb12u1", "1.2-3", 1},
		{"1.2-3~deb12u1", "1.2-3", -1},
		{"2.30-1", "2.30-1+b1", -1},
		{"7.6p1-4", "7.6p1-4ubuntu0.1", -1},
		{"1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u4", -1},
		{"3.0.11-1~deb12u2", "3.0.11-1~deb12u1", 1},
		{"1.0a", "1.0", 1},
		{"1.0a", "1.0b", -1},
		{"1.0+", "1.0a", 1},
		{"10", "9", 1},
		{"1.010", "1.10", 0},
		{"6.17.2-1-pve", "6.17.4-2-pve", -1},
		{"2.39.3-9ubuntu6.6", "2.39.3-9ubuntu6.10", -1},
		{"1.2.3", "1.2.3-0", 0},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := Compare(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d (reversed)", c.b, c.a, got, -c.want)
		}
	}
}
