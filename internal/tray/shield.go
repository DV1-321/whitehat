// Package tray is whitehat's icon by the clock on Windows (the notification
// area): a shield in the colour of how things stand, a tooltip that says it in
// a few words, a notice when it gets worse, and a click that opens the page.
// It is written against Windows' own libraries with the standard library
// alone, and holds no rights: it reads how things stand and starts the page,
// which asks for its own sign-in.
//
// On Linux and macOS a program needs code in C for such an icon, so whitehat
// says how things stand in a notice at sign-in there instead (whitehat notice).
package tray

import (
	"math"

	"whitehat/internal/glance"
)

// Colours of the shield by how things stand: grey, green, amber, red.
var Colours = map[glance.Level][3]uint8{
	glance.Unknown: {128, 128, 128},
	glance.Fine:    {46, 158, 79},
	glance.Look:    {232, 163, 23},
	glance.Urgent:  {217, 48, 37},
}

// Shield draws whitehat's shield in colour c, size by size pixels, with a
// darker rim: rows from the top down, each pixel blue, green, red and alpha,
// alpha not multiplied in, as Windows takes an icon's colours.
func Shield(size int, c [3]uint8) []byte {
	const n = 4 // samples across each pixel, for smooth edges
	rim := float64(size) / 16 * 1.1
	if rim < 1 {
		rim = 1
	}
	out := make([]byte, size*size*4)
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var covered, inner int
			for sy := 0; sy < n; sy++ {
				for sx := 0; sx < n; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/n) / float64(size)
					y := (float64(py) + (float64(sy)+0.5)/n) / float64(size)
					if !inShield(x, y, 0) {
						continue
					}
					covered++
					if inShield(x, y, rim/float64(size)) {
						inner++
					}
				}
			}
			if covered == 0 {
				continue
			}
			// The rim is the colour at 60%; the inside the colour itself.
			share := float64(inner) / float64(covered)
			mix := func(v uint8) byte {
				f := float64(v)
				return byte(math.Round(f*share + f*0.6*(1-share)))
			}
			i := (py*size + px) * 4
			out[i], out[i+1], out[i+2] = mix(c[2]), mix(c[1]), mix(c[0])
			out[i+3] = byte(math.Round(255 * float64(covered) / (n * n)))
		}
	}
	return out
}

// inShield reports whether the point x, y (0 to 1 across and down) lies in the
// shield made smaller by in on every side: straight sides that curve to a
// point at the bottom.
func inShield(x, y, in float64) bool {
	const top, bend, bottom, half = 0.06, 0.52, 0.96, 0.42
	if y < top+in || y > bottom-in {
		return false
	}
	w := half - in
	if y > bend {
		t := (y - bend) / (bottom - in - bend)
		w *= math.Pow(math.Cos(t*math.Pi/2), 0.8)
	}
	return math.Abs(x-0.5) <= w
}
