// Package pdf turns the Markdown that whitehat writes into a plain PDF, using
// only the standard library. It understands the small subset the reports use:
// headings, paragraphs, "- " lists and pipe tables. Links become their text,
// so a PDF never carries a clickable address taken from host or feed data.
// The output depends only on the input: the same report gives the same bytes.
package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"regexp"
	"strings"
)

const (
	pageW, pageH = 595.0, 842.0 // A4, in points
	margin       = 50.0
	bottom       = 56.0
	textW        = pageW - 2*margin
	cellPad      = 6.0
)

// Helvetica advance widths for characters 32 to 126, in 1/1000 of the font size.
var helv = [95]int{
	278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
	1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
	667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
	333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
	556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
}

func width(s string, size float64, bold bool) float64 {
	n := 0
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 32 && c <= 126 {
			n += helv[c-32]
		} else {
			n += 556
		}
	}
	w := float64(n) * size / 1000
	if bold {
		w *= 1.08 // Helvetica-Bold is a little wider; this keeps lines inside the margin
	}
	return w
}

var (
	linkRe = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	// Characters outside Latin-1 that the PDF fonts can still show.
	winAnsi = map[rune]string{'→': "->", '≥': ">=", '≤': "<=", '–': "\x96", '—': "\x97", '‘': "\x91", '’': "\x92", '“': "\x93", '”': "\x94", '•': "\x95", '…': "\x85"}
)

// plain removes Markdown markup from one piece of text and converts it to the
// single-byte encoding of the PDF fonts (WinAnsi).
func plain(s string) string {
	s = strings.NewReplacer(`\\`, "\x04", `\[`, "\x01", `\]`, "\x02", `\|`, "\x03").Replace(s)
	s = linkRe.ReplaceAllString(s, "$1")
	s = strings.NewReplacer("**", "", "`", "").Replace(s)
	if len(s) > 1 && strings.HasPrefix(s, "*") && strings.HasSuffix(s, "*") {
		s = s[1 : len(s)-1]
	}
	s = strings.NewReplacer("&lt;", "<", "&#47;", "/", "\x01", "[", "\x02", "]", "\x03", "|", "\x04", `\`).Replace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteByte(' ')
		case r < 32 || r == 127:
		case winAnsi[r] != "":
			b.WriteString(winAnsi[r])
		case r < 127, r >= 0xA0 && r <= 0xFF:
			b.WriteByte(byte(r))
		default:
			b.WriteByte('?')
		}
	}
	return strings.TrimSpace(b.String())
}

// wrap breaks text into lines no wider than max. A word that is too long for
// a line by itself (a hash, a path) is cut.
func wrap(s string, size float64, bold bool, max float64) []string {
	var lines []string
	cur := ""
	for _, word := range strings.Fields(s) {
		// A single character cannot be cut any further, however narrow the line.
		for len(word) > 1 && width(word, size, bold) > max {
			if cur != "" {
				lines, cur = append(lines, cur), ""
			}
			n := len(word) - 1
			for n > 1 && width(word[:n], size, bold) > max {
				n--
			}
			lines, word = append(lines, word[:n]), word[n:]
		}
		switch {
		case cur == "":
			cur = word
		case width(cur+" "+word, size, bold) <= max:
			cur += " " + word
		default:
			lines, cur = append(lines, cur), word
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

type doc struct {
	pages []*bytes.Buffer
	y     float64
}

func (d *doc) newPage() {
	d.pages = append(d.pages, &bytes.Buffer{})
	d.y = pageH - margin
}

func (d *doc) need(h float64) {
	if len(d.pages) == 0 || d.y-h < bottom {
		d.newPage()
	}
}

var pdfEsc = strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`)

func (d *doc) text(x, y, size float64, bold bool, s string) {
	font := "F1"
	if bold {
		font = "F2"
	}
	fmt.Fprintf(d.pages[len(d.pages)-1], "BT /%s %.1f Tf %.2f %.2f Td (%s) Tj ET\n", font, size, x, y, pdfEsc.Replace(s))
}

func (d *doc) rule(y, gray float64) {
	fmt.Fprintf(d.pages[len(d.pages)-1], "%.2f G 0.5 w %.2f %.2f m %.2f %.2f l S\n", gray, margin, y, pageW-margin, y)
}

// para writes wrapped text at the current position.
func (d *doc) para(s string, size float64, bold bool, indent float64, bullet bool) {
	lead := size * 1.35
	for i, line := range wrap(s, size, bold, textW-indent) {
		d.need(lead)
		d.y -= lead
		if bullet && i == 0 {
			d.text(margin+indent-9, d.y, size, false, "\x95")
		}
		d.text(margin+indent, d.y, size, bold, line)
	}
}

func splitRow(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.TrimSuffix(strings.TrimPrefix(line, "|"), "|")
	var cells []string
	var cur strings.Builder
	for i := 0; i < len(line); i++ {
		if line[i] == '\\' && i+1 < len(line) {
			cur.WriteByte(line[i])
			cur.WriteByte(line[i+1])
			i++
			continue
		}
		if line[i] == '|' {
			cells = append(cells, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(line[i])
	}
	return append(cells, cur.String())
}

func isSeparator(cells []string) bool {
	for _, c := range cells {
		if strings.Trim(strings.TrimSpace(c), "-:") != "" {
			return false
		}
	}
	return true
}

func (d *doc) table(rows [][]string) {
	const size = 8.0
	lead := size * 1.3
	n := 0
	for _, r := range rows {
		if len(r) > n {
			n = len(r)
		}
	}
	if n == 0 {
		return
	}
	// Column widths: what each column would like, shrunk to fit the page.
	avail := textW - float64(n-1)*cellPad
	nat := make([]float64, n)
	for ri, r := range rows {
		for i, c := range r {
			if w := width(c, size, ri == 0); w > nat[i] {
				nat[i] = w
			}
		}
	}
	col := make([]float64, n)
	sum, over := 0.0, 0.0
	for i := range col {
		col[i] = nat[i]
		if col[i] > avail/float64(n) {
			col[i] = avail / float64(n)
		}
		sum += col[i]
		over += nat[i] - col[i]
	}
	if over > 0 {
		spare := avail - sum
		for i := range col {
			col[i] += spare * (nat[i] - col[i]) / over
		}
	}
	for ri, r := range rows {
		cells := make([][]string, n)
		h := 1
		for i := 0; i < n; i++ {
			if i < len(r) {
				cells[i] = wrap(r[i], size, ri == 0, col[i])
			}
			if len(cells[i]) > h {
				h = len(cells[i])
			}
		}
		if h > 40 {
			h = 40 // one cell never takes more than most of a page
		}
		d.need(float64(h)*lead + 5)
		top := d.y
		x := margin
		for i := 0; i < n; i++ {
			for li, line := range cells[i] {
				if li == h {
					break
				}
				d.text(x, top-float64(li+1)*lead, size, ri == 0, line)
			}
			x += col[i] + cellPad
		}
		d.y = top - float64(h)*lead - 3
		gray := 0.8
		if ri == 0 {
			gray = 0.4
		}
		d.rule(d.y, gray)
		d.y -= 2
	}
	d.y -= 6
}

// FromMarkdown renders src as a PDF. The title goes into the page footer and
// the document properties.
func FromMarkdown(src, title string) []byte {
	d := &doc{}
	d.newPage()
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], " ")
		switch {
		case strings.TrimSpace(line) == "":
			d.y -= 5
		case strings.HasPrefix(line, "### "):
			d.need(40)
			d.y -= 4
			d.para(plain(line[4:]), 11, true, 0, false)
		case strings.HasPrefix(line, "## "):
			d.need(60)
			d.y -= 10
			d.para(plain(line[3:]), 14, true, 0, false)
			d.y -= 3
			d.rule(d.y, 0.6)
		case strings.HasPrefix(line, "# "):
			d.need(60)
			d.para(plain(line[2:]), 19, true, 0, false)
			d.y -= 4
		case strings.HasPrefix(line, "|"):
			var rows [][]string
			for ; i < len(lines) && strings.HasPrefix(lines[i], "|"); i++ {
				cells := splitRow(lines[i])
				if isSeparator(cells) {
					continue
				}
				for k := range cells {
					cells[k] = plain(cells[k])
				}
				rows = append(rows, cells)
			}
			i--
			d.table(rows)
		case strings.HasPrefix(line, "- "):
			d.para(plain(line[2:]), 10, false, 14, true)
		default:
			d.para(plain(line), 10, false, 0, false)
		}
	}
	return d.bytes(plain(title))
}

func (d *doc) bytes(title string) []byte {
	var out bytes.Buffer
	var offsets []int
	obj := func(body string) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	out.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	n := len(d.pages)
	kids := make([]string, n)
	for i := range kids {
		kids[i] = fmt.Sprintf("%d 0 R", 5+2*i)
	}
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj(fmt.Sprintf("<< /Type /Pages /Count %d /Kids [%s] >>", n, strings.Join(kids, " ")))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	for i, p := range d.pages {
		d.pages = d.pages[:i+1] // text() writes to the last page
		foot := fmt.Sprintf("Page %d of %d", i+1, n)
		fmt.Fprintf(p, "0.4 g\n")
		d.text(margin, 32, 8, false, title)
		d.text(pageW-margin-width(foot, 8, false), 32, 8, false, foot)
		d.pages = d.pages[:n]
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		zw.Write(p.Bytes())
		zw.Close()
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>", pageW, pageH, 6+2*i))
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n", len(offsets), z.Len())
		out.Write(z.Bytes())
		out.WriteString("\nendstream\nendobj\n")
	}
	obj(fmt.Sprintf("<< /Title (%s) /Producer (whitehat) >>", pdfEsc.Replace(title)))
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, len(offsets), xref)
	return out.Bytes()
}
