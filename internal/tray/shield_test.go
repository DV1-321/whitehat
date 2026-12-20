package tray

import (
	"testing"

	"whitehat/internal/glance"
)

func TestShield(t *testing.T) {
	for _, size := range []int{16, 20, 24, 32, 48} {
		c := Colours[glance.Fine]
		px := Shield(size, c)
		if len(px) != size*size*4 {
			t.Fatalf("%d: %d bytes", size, len(px))
		}
		at := func(x, y int) []byte { i := (y*size + x) * 4; return px[i : i+4] }
		// The corners are clear, the middle is the colour itself, unmixed.
		for _, p := range [][2]int{{0, 0}, {size - 1, 0}, {0, size - 1}, {size - 1, size - 1}} {
			if a := at(p[0], p[1])[3]; a != 0 {
				t.Errorf("%d: corner %v has alpha %d", size, p, a)
			}
		}
		if m := at(size/2, size/3); m[3] != 255 || m[0] != c[2] || m[1] != c[1] || m[2] != c[0] {
			t.Errorf("%d: middle %v, want %v", size, m, c)
		}
		// The rim is darker than the inside.
		edge := at(size/2, int(0.095*float64(size)))
		if edge[3] == 0 || edge[1] >= c[1] {
			t.Errorf("%d: top edge %v", size, edge)
		}
	}
	if len(Colours) != 4 {
		t.Errorf("a colour for each level: %v", Colours)
	}
}
