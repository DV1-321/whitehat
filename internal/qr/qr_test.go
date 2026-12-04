package qr

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

func rows(c *Code) string {
	var b strings.Builder
	for y := 0; y < c.Size; y++ {
		if y > 0 {
			b.WriteByte('/')
		}
		for x := 0; x < c.Size; x++ {
			if c.Dark(x, y) {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
	}
	return b.String()
}

// testdata/golden.txt holds codes made by another implementation (segno
// 1.6.6) for a text that fills each version this package makes, with each of
// the eight masks. Every module must agree. (Texts that leave room are not in
// the file: that implementation pads them with one more zero byte than the
// standard asks for. A separate decoder read this package's codes for such
// texts back as written when the package was made.)
func TestAgainstAnotherImplementation(t *testing.T) {
	b, err := os.ReadFile("testdata/golden.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 4 {
			t.Fatalf("line %q", line)
		}
		m, _ := strconv.Atoi(f[1])
		c, err := encode(f[0], m)
		if err != nil {
			t.Fatal(err)
		}
		if got := rows(c); got != f[3] {
			t.Errorf("%q, mask %s (theirs chose %s): the modules differ", f[0], f[1], f[2])
		}
		n++
	}
	if n != 48 {
		t.Errorf("only %d codes compared", n)
	}
}

func TestLimitsAndSVG(t *testing.T) {
	if _, err := Encode(strings.Repeat("x", MaxBytes+1)); err == nil {
		t.Error("a text that is too long was taken")
	}
	if _, err := Encode(""); err == nil {
		t.Error("an empty text was taken")
	}
	c, err := Encode("ntfy://ntfy.sh/abcde-fghjk-mnpqr-stuvw")
	if err != nil {
		t.Fatal(err)
	}
	svg := c.SVG(200, `a "code" <here>`)
	for _, want := range []string{`width="200"`, `aria-label="a &quot;code&quot; &lt;here&gt;"`, `fill="#fff"`, "</svg>"} {
		if !strings.Contains(svg, want) {
			t.Errorf("the svg lacks %s", want)
		}
	}
	if strings.Contains(svg, "script") || strings.Contains(svg, "style") || strings.Contains(svg, "ntfy") {
		t.Error("the svg holds more than the picture")
	}
}
