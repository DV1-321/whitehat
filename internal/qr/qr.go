// Package qr draws a QR code for a short text, so that a phone's camera can
// take over a link instead of a person typing it.
//
// It is small on purpose: bytes only, error correction level M, versions 1 to
// 6 (at most 106 bytes), which is enough for the links whitehat shows. It
// follows ISO/IEC 18004. Nothing here reads a file or the network.
package qr

import (
	"errors"
	"fmt"
	"strings"
)

// MaxBytes is the longest text Encode takes.
const MaxBytes = 106

// versions 1 to 6 at level M: error correction codewords per block, blocks,
// and data codewords per block. In these versions all blocks have one size.
var versions = [...]struct{ ec, blocks, data int }{
	{}, {10, 1, 16}, {16, 1, 28}, {26, 1, 44}, {18, 2, 32}, {24, 2, 43}, {16, 4, 27},
}

// Code is a QR code: Size modules a side, without the quiet zone around it.
type Code struct {
	Size int
	dark [][]bool
	fn   [][]bool // modules that belong to a fixed pattern, not to the data
}

// Dark reports whether the module in column x, row y is dark.
func (c *Code) Dark(x, y int) bool {
	return x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.dark[y][x]
}

// Encode makes the code for text, with the mask the standard's scoring likes
// best.
func Encode(text string) (*Code, error) {
	best, bestScore := (*Code)(nil), 0
	for mask := 0; mask < 8; mask++ {
		c, err := encode(text, mask)
		if err != nil {
			return nil, err
		}
		if s := c.penalty(); best == nil || s < bestScore {
			best, bestScore = c, s
		}
	}
	return best, nil
}

func encode(text string, mask int) (*Code, error) {
	if text == "" {
		return nil, errors.New("nothing to encode")
	}
	if len(text) > MaxBytes {
		return nil, fmt.Errorf("the text is %d bytes; a code here holds at most %d", len(text), MaxBytes)
	}
	ver := 1
	for versions[ver].blocks*versions[ver].data-2 < len(text) {
		ver++
	}
	v := versions[ver]
	// The data: mode 0100 (bytes), the length, the bytes, a terminator, and
	// padding up to the version's room.
	var bits bitBuf
	bits.add(4, 4)
	bits.add(uint(len(text)), 8)
	for i := 0; i < len(text); i++ {
		bits.add(uint(text[i]), 8)
	}
	room := v.blocks * v.data * 8
	for i := 0; i < 4 && len(bits) < room; i++ {
		bits = append(bits, false)
	}
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	for pad := uint(0xEC); len(bits) < room; pad ^= 0xEC ^ 0x11 {
		bits.add(pad, 8)
	}
	data := bits.bytes()
	// Error correction for each block, then the blocks interleaved.
	div := rsDivisor(v.ec)
	blocks := make([][]byte, v.blocks)
	for b := range blocks {
		d := data[b*v.data : (b+1)*v.data]
		blocks[b] = append(append([]byte{}, d...), rsRemainder(d, div)...)
	}
	var all []byte
	for i := 0; i < v.data+v.ec; i++ {
		for _, b := range blocks {
			all = append(all, b[i])
		}
	}

	c := &Code{Size: 17 + 4*ver}
	c.dark, c.fn = make([][]bool, c.Size), make([][]bool, c.Size)
	for i := range c.dark {
		c.dark[i], c.fn[i] = make([]bool, c.Size), make([]bool, c.Size)
	}
	// The fixed patterns: timing lines, three finders, one alignment square.
	for i := 0; i < c.Size; i++ {
		c.set(6, i, i%2 == 0)
		c.set(i, 6, i%2 == 0)
	}
	for _, p := range [][2]int{{3, 3}, {c.Size - 4, 3}, {3, c.Size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				if x, y, d := p[0]+dx, p[1]+dy, max(abs(dx), abs(dy)); x >= 0 && y >= 0 && x < c.Size && y < c.Size {
					c.set(x, y, d != 2 && d != 4)
				}
			}
		}
	}
	if ver > 1 {
		for dy := -2; dy <= 2; dy++ {
			for dx := -2; dx <= 2; dx++ {
				c.set(c.Size-7+dx, c.Size-7+dy, max(abs(dx), abs(dy)) != 1)
			}
		}
	}
	c.format(mask) // also reserves the modules, before the data goes in
	// The data, in the zigzag from the bottom right corner.
	i := 0
	for right := c.Size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < c.Size; vert++ {
			for j := 0; j < 2; j++ {
				x, y := right-j, vert
				if (right+1)&2 == 0 {
					y = c.Size - 1 - vert
				}
				if !c.fn[y][x] && i < len(all)*8 {
					c.dark[y][x] = all[i>>3]>>(7-i&7)&1 != 0
					i++
				}
			}
		}
	}
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if !c.fn[y][x] && masked(mask, x, y) {
				c.dark[y][x] = !c.dark[y][x]
			}
		}
	}
	return c, nil
}

func (c *Code) set(x, y int, dark bool) { c.dark[y][x], c.fn[y][x] = dark, true }

// format writes the 15 bits that say "level M, this mask", twice.
func (c *Code) format(mask int) {
	data := uint(mask) // level M is 00
	rem := data
	for i := 0; i < 10; i++ {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return bits>>uint(i)&1 != 0 }
	for i := 0; i <= 5; i++ {
		c.set(8, i, bit(i))
	}
	c.set(8, 7, bit(6))
	c.set(8, 8, bit(7))
	c.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		c.set(14-i, 8, bit(i))
	}
	for i := 0; i < 8; i++ {
		c.set(c.Size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		c.set(8, c.Size-15+i, bit(i))
	}
	c.set(8, c.Size-8, true)
}

func masked(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	}
	return ((x+y)%2+x*y%3)%2 == 0
}

// penalty scores a code as the standard does: lower reads better.
func (c *Code) penalty() int {
	n, score, darkCount := c.Size, 0, 0
	line := func(get func(i int) bool) {
		run, last := 0, false
		var s strings.Builder
		for i := 0; i < n; i++ {
			d := get(i)
			if i > 0 && d == last {
				run++
			} else {
				run = 1
			}
			if run == 5 {
				score += 3
			} else if run > 5 {
				score++
			}
			last = d
			if d {
				s.WriteByte('1')
			} else {
				s.WriteByte('0')
			}
		}
		// A run that looks like a finder, with four light modules beside it.
		score += 40 * (strings.Count(s.String(), "10111010000") + strings.Count(s.String(), "00001011101"))
	}
	for a := 0; a < n; a++ {
		line(func(i int) bool { return c.dark[a][i] })
		line(func(i int) bool { return c.dark[i][a] })
	}
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if c.dark[y][x] {
				darkCount++
			}
			if x+1 < n && y+1 < n && c.dark[y][x] == c.dark[y][x+1] && c.dark[y][x] == c.dark[y+1][x] && c.dark[y][x] == c.dark[y+1][x+1] {
				score += 3
			}
		}
	}
	// How far the share of dark modules is from one half, in steps of 5%.
	total := n * n
	k := (abs(darkCount*20-total*10)+total-1)/total - 1
	return score + 10*k
}

// SVG returns the code as one svg element, px pixels a side, with the light
// border a reader needs. It holds no script and no style.
func (c *Code) SVG(px int, label string) string {
	const quiet = 4
	side := c.Size + 2*quiet
	var b strings.Builder
	label = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(label)
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="%s"><rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, px, px, side, side, label, side, side)
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if !c.dark[y][x] {
				continue
			}
			run := 1
			for x+run < c.Size && c.dark[y][x+run] {
				run++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", x+quiet, y+quiet, run, run)
			x += run - 1
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

type bitBuf []bool

func (b *bitBuf) add(v uint, n int) {
	for i := n - 1; i >= 0; i-- {
		*b = append(*b, v>>uint(i)&1 != 0)
	}
}

func (b bitBuf) bytes() []byte {
	out := make([]byte, len(b)/8)
	for i, bit := range b {
		if bit {
			out[i>>3] |= 1 << (7 - uint(i)&7)
		}
	}
	return out
}

// Reed-Solomon over GF(2^8) with the polynomial 0x11D.

func gfMul(x, y byte) byte {
	z := 0
	for i := 7; i >= 0; i-- {
		z = z<<1 ^ (z>>7)*0x11D
		z ^= int(y>>uint(i)&1) * int(x)
	}
	return byte(z)
}

func rsDivisor(degree int) []byte {
	res := make([]byte, degree)
	res[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := range res {
			res[j] = gfMul(res[j], root)
			if j+1 < len(res) {
				res[j] ^= res[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	return res
}

func rsRemainder(data, div []byte) []byte {
	res := make([]byte, len(div))
	for _, b := range data {
		f := b ^ res[0]
		copy(res, res[1:])
		res[len(res)-1] = 0
		for i := range res {
			res[i] ^= gfMul(div[i], f)
		}
	}
	return res
}

func abs(a int) int {
	if a < 0 {
		return -a
	}
	return a
}
