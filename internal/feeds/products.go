package feeds

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Installed programs and the public CVE records.
//
// CISA's Vulnrichment archive (ssvc.go) is every public CVE record, and a
// record says which product it is about and which versions. whitehat already
// downloads that archive, so no other source is needed to ask: is the 7-Zip,
// the browser or the Java installed here a version a record names?
//
// Two things make that question hard, and both are answered on the careful
// side:
//
//   - Names. A record says "RARLAB WinRAR"; Windows says "WinRAR 7.01
//     (64-bit)". Guessing which record means which program would raise
//     findings about the wrong program. So whitehat checks only the programs
//     in the list below, each with the exact names records use for it and the
//     name Windows shows. A program not in the list is not checked, and the
//     report says so.
//   - Versions. Records write them in several ways. Only the ways below are
//     read; an entry written another way is left out, never guessed.
//
// Microsoft Office is not in the list: Microsoft's records give a web address
// where the fixed version should be, so there is nothing to compare with.

// productCatalog is raised whenever Catalog or the reading of versions
// changes, so the index is made again from the archive already downloaded.
const productCatalog = 1

const productIndex = "ssvc/products.jsonl"

// Product is one program whitehat can look up.
type Product struct {
	ID, Name string
	// Names are the vendor and product a CVE record gives, in lower case with
	// "_" read as a space.
	Names [][2]string
	// Installed matches the name in the list of installed programs. With
	// FromName its first group is the version; otherwise the list's own
	// version column is used.
	Installed *regexp.Regexp
	FromName  bool
	// Java: records name the last affected release of each line (17.0.12,
	// 8u421); every earlier release of that line is affected too.
	Java bool
	// Line says how the maker keeps older releases alive, which decides how
	// "before 22.14.1" and "before 24.22.3" in one record are read and which
	// fixed version is the one to advise:
	//   0: lines are the first two numbers (Python 3.12.x and 3.13.x);
	//   1: lines are the first number (Node.js 22.x and 24.x);
	//  -1: there are no lines, only the newest release is kept up (7-Zip).
	Line int
}

// Catalog is the list. Keep it to programs whose records give versions that
// can be compared, and whose installed name cannot be mistaken.
var Catalog = []Product{
	{ID: "7-zip", Line: -1, Name: "7-Zip", Names: [][2]string{{"7-zip", "7-zip"}}, Installed: regexp.MustCompile(`^7-Zip \d`)},
	{ID: "chrome", Line: -1, Name: "Google Chrome", Names: [][2]string{{"google", "chrome"}}, Installed: regexp.MustCompile(`^Google Chrome$`)},
	{ID: "firefox", Line: 1, Name: "Mozilla Firefox", Names: [][2]string{{"mozilla", "firefox"}}, Installed: regexp.MustCompile(`^Mozilla Firefox( \(|$)`)},
	{ID: "firefox-esr", Line: 1, Name: "Mozilla Firefox ESR", Names: [][2]string{{"mozilla", "firefox esr"}}, Installed: regexp.MustCompile(`^Mozilla Firefox ESR( \(|$)`)},
	{ID: "thunderbird", Line: 1, Name: "Mozilla Thunderbird", Names: [][2]string{{"mozilla", "thunderbird"}}, Installed: regexp.MustCompile(`^Mozilla Thunderbird( \(|$)`)},
	{ID: "vlc", Line: -1, Name: "VLC media player", Names: [][2]string{{"videolan", "vlc media player"}, {"videolan", "vlc"}}, Installed: regexp.MustCompile(`^VLC media player( |$)`)},
	{ID: "winrar", Line: -1, Name: "WinRAR", Names: [][2]string{{"rarlab", "winrar"}}, Installed: regexp.MustCompile(`^WinRAR \d`)},
	{ID: "notepad++", Line: -1, Name: "Notepad++", Names: [][2]string{{"notepad-plus-plus", "notepad-plus-plus"}, {"notepad++", "notepad++"}}, Installed: regexp.MustCompile(`^Notepad\+\+( |$)`)},
	{ID: "putty", Line: -1, Name: "PuTTY", Names: [][2]string{{"putty", "putty"}}, Installed: regexp.MustCompile(`^PuTTY release `)},
	{ID: "wireshark", Name: "Wireshark", Names: [][2]string{{"wireshark foundation", "wireshark"}, {"wireshark", "wireshark"}}, Installed: regexp.MustCompile(`^Wireshark \d`)},
	{ID: "virtualbox", Name: "Oracle VirtualBox", Names: [][2]string{{"oracle corporation", "vm virtualbox"}, {"oracle corporation", "oracle vm virtualbox"}, {"oracle", "vm virtualbox"}}, Installed: regexp.MustCompile(`^Oracle (VM )?VirtualBox \d`)},
	{ID: "docker-desktop", Line: -1, Name: "Docker Desktop", Names: [][2]string{{"docker", "docker desktop"}, {"docker inc.", "docker desktop"}}, Installed: regexp.MustCompile(`^Docker Desktop$`)},
	{ID: "vscode", Line: -1, Name: "Visual Studio Code", Names: [][2]string{{"microsoft", "visual studio code"}}, Installed: regexp.MustCompile(`^Microsoft Visual Studio Code( \(|$)`)},
	{ID: "python", Name: "Python", Names: [][2]string{{"python software foundation", "cpython"}}, Installed: regexp.MustCompile(`^Python (\d+\.\d+\.\d+) \(\d+-bit\)$`), FromName: true},
	{ID: "node.js", Line: 1, Name: "Node.js", Names: [][2]string{{"the node.js project", "node.js"}, {"nodejs", "node"}, {"nodejs", "node.js"}}, Installed: regexp.MustCompile(`^Node\.js$`)},
	{ID: "git", Name: "Git", Names: [][2]string{{"git", "git"}}, Installed: regexp.MustCompile(`^Git$`)},
	{ID: "libreoffice", Name: "LibreOffice", Names: [][2]string{{"the document foundation", "libreoffice"}}, Installed: regexp.MustCompile(`^LibreOffice \d`)},
	{ID: "tailscale", Line: -1, Name: "Tailscale", Names: [][2]string{{"tailscale", "tailscale"}}, Installed: regexp.MustCompile(`^Tailscale$`)},
	{ID: "java", Name: "Java", Java: true,
		Names:     [][2]string{{"oracle corporation", "oracle java se"}, {"oracle corporation", "java se jdk and jre"}, {"oracle corporation", "java se"}, {"oracle", "java se"}, {"oracle", "jdk"}},
		Installed: regexp.MustCompile(`(?i)OpenJDK|Temurin|\bZulu\b|Corretto|^Java(\(TM\))? (\d+ Update \d+|SE (Development Kit|Runtime Environment) \d)`)},
}

// ProductByID finds a program of the catalog.
func ProductByID(id string) (Product, bool) {
	for _, p := range Catalog {
		if p.ID == id {
			return p, true
		}
	}
	return Product{}, false
}

// InstalledProduct says which program of the catalog a row of the installed
// programs is, and its version as dotted numbers; ok is false for every
// other program and for a version that cannot be read.
func InstalledProduct(name, version string) (p Product, v string, ok bool) {
	name = strings.TrimSpace(name)
	for _, c := range Catalog {
		m := c.Installed.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		switch {
		case c.Java:
			v = javaInstalled(name, version)
		case c.FromName && len(m) > 1:
			v = dotted(m[1])
		default:
			v = dotted(version)
		}
		return c, v, v != ""
	}
	return Product{}, "", false
}

var (
	dottedRe     = regexp.MustCompile(`^v?(\d{1,9}(?:\.\d{1,9}){0,5})`)
	javaUpdateRe = regexp.MustCompile(`(?i)\b(\d+) Update (\d+)\b`)
	javaURe      = regexp.MustCompile(`^(\d+)u(\d+)`)
)

// dotted returns the dotted numbers a version starts with, or "".
func dotted(s string) string {
	if m := dottedRe.FindStringSubmatch(strings.TrimSpace(s)); m != nil {
		return m[1]
	}
	return ""
}

// javaVersion reads a Java version as three numbers: 17.0.12, and 8u421 as
// 8.0.421.
func javaVersion(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, ":"); i >= 0 {
		s = strings.TrimSpace(s[i+1:]) // "Oracle Java SE: 8u421"
	}
	if m := javaURe.FindStringSubmatch(s); m != nil {
		return m[1] + ".0." + m[2]
	}
	d := dotted(s)
	if d == "" {
		return ""
	}
	f := strings.Split(d, ".")
	if f[0] == "1" && len(f) > 1 {
		return "" // 1.8.0_421 and the like: the update is not in the dotted part
	}
	for len(f) < 3 {
		f = append(f, "0")
	}
	return strings.Join(f[:3], ".")
}

func javaInstalled(name, version string) string {
	if m := javaUpdateRe.FindStringSubmatch(name); m != nil {
		return m[1] + ".0." + m[2] // "Java 8 Update 431"
	}
	return javaVersion(version)
}

// CompareVersions compares two versions of dotted numbers; a missing number
// counts as 0, so 26.06 and 26.6.0 are equal.
func CompareVersions(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q int
		if i < len(x) {
			p, _ = strconv.Atoi(x[i])
		}
		if i < len(y) {
			q, _ = strconv.Atoi(y[i])
		}
		if p != q {
			if p < q {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Range is one statement of a record about versions. From is where it starts
// ("" for "every version before"); Lt and Le end it; Eq names one version.
type Range struct {
	From string `json:"from,omitempty"`
	Lt   string `json:"lt,omitempty"`
	Le   string `json:"le,omitempty"`
	Eq   string `json:"eq,omitempty"`
}

// ProductCVE is one CVE record about one program of the catalog.
type ProductCVE struct {
	CVE      string  `json:"cve"`
	Product  string  `json:"product"`
	Title    string  `json:"title,omitempty"`
	Severity string  `json:"severity,omitempty"` // critical, high, medium, low or ""
	Ranges   []Range `json:"ranges"`
}

// Products holds the records per program.
type Products struct {
	by map[string][]ProductCVE
	n  int
}

// For returns the records about one program.
func (p *Products) For(id string) []ProductCVE {
	if p == nil {
		return nil
	}
	return p.by[id]
}

// Len is the number of records held.
func (p *Products) Len() int {
	if p == nil {
		return 0
	}
	return p.n
}

// SameLine reports whether two versions are of one line of releases of this
// program (see Line). A program without lines has only one.
func (p Product) SameLine(a, b string) bool {
	if p.Line < 0 {
		return true
	}
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	if p.Line == 1 || len(x) < 2 || len(y) < 2 {
		return x[0] == y[0]
	}
	return x[0] == y[0] && x[1] == y[1]
}

// Affects says whether the record names this installed version, and the
// version it says the weakness ends at ("" when it gives none).
//
// A record often says "before 5.0.38" and "before 5.1.20" for two lines of
// releases without saying where each line starts. Read one by one, 5.0.40
// would be "before 5.1.20" and wrongly affected. So with several such
// statements, a version counts only against the statement of its own line
// (see Product.Line), or when it is older than all of them. For a program
// without lines the statements are one: before the highest of them.
func (c ProductCVE) Affects(v string, p Product) (bool, string) {
	if v == "" {
		return false, ""
	}
	if p.Java {
		major := strings.SplitN(v, ".", 2)[0]
		for _, r := range c.Ranges {
			if r.Eq != "" && strings.SplitN(r.Eq, ".", 2)[0] == major && CompareVersions(v, r.Eq) <= 0 {
				return true, "a release later than " + r.Eq
			}
		}
		return false, ""
	}
	var open []Range
	for _, r := range c.Ranges {
		switch {
		case r.Eq != "":
			if CompareVersions(v, r.Eq) == 0 {
				return true, ""
			}
		case r.From == "":
			open = append(open, r)
		case CompareVersions(v, r.From) >= 0 && r.below(v):
			return true, r.Lt
		}
	}
	if len(open) == 1 && open[0].below(v) {
		return true, open[0].Lt
	}
	if len(open) > 1 {
		lowest, hit := open[0], Range{}
		for _, r := range open {
			// Of several statements about the version's own line, the highest
			// end is where the weakness ends.
			if r.below(v) && p.SameLine(v, r.end()) && (hit == (Range{}) || CompareVersions(r.end(), hit.end()) > 0) {
				hit = r
			}
			if CompareVersions(r.end(), lowest.end()) < 0 {
				lowest = r
			}
		}
		if hit != (Range{}) {
			return true, hit.Lt
		}
		if lowest.below(v) {
			return true, lowest.Lt
		}
	}
	return false, ""
}

func (r Range) end() string {
	if r.Lt != "" {
		return r.Lt
	}
	return r.Le
}

// below reports whether v is before the end of the range.
func (r Range) below(v string) bool {
	switch {
	case r.Lt != "":
		return CompareVersions(v, r.Lt) < 0
	case r.Le != "":
		return CompareVersions(v, r.Le) <= 0
	}
	return false
}

// cveAffected is the part of a CVE record that names products and versions.
type cveAffected struct {
	Vendor   string `json:"vendor"`
	Product  string `json:"product"`
	Versions []struct {
		Version         string `json:"version"`
		Status          string `json:"status"`
		LessThan        string `json:"lessThan"`
		LessThanOrEqual string `json:"lessThanOrEqual"`
	} `json:"versions"`
}

var (
	productOf = func() map[[2]string]string {
		m := map[[2]string]string{}
		for _, p := range Catalog {
			for _, n := range p.Names {
				m[n] = p.ID
			}
		}
		return m
	}()
	exprRe    = regexp.MustCompile(`^(<=|>=|<|=)?\s*v?(\d[\d.]*)$`)
	wholeNum  = regexp.MustCompile(`^v?\d{1,9}(\.\d{1,9}){0,5}$`)
	severityW = map[string]bool{"critical": true, "high": true, "medium": true, "low": true}
)

func recordName(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.ReplaceAll(s, "_", " "))), " ")
}

// whole returns s as dotted numbers when it is nothing else, or "".
func whole(s string) string {
	s = strings.TrimSpace(s)
	if !wholeNum.MatchString(s) {
		return ""
	}
	return strings.TrimPrefix(s, "v")
}

// productRanges reads what one "affected" entry says about a program of the
// catalog: the program's id and the version statements that could be read.
func productRanges(a cveAffected) (string, []Range) {
	id, ok := productOf[[2]string{recordName(a.Vendor), recordName(a.Product)}]
	if !ok {
		return "", nil
	}
	p, _ := ProductByID(id)
	var out []Range
	for _, v := range a.Versions {
		if !strings.EqualFold(strings.TrimSpace(v.Status), "affected") {
			continue
		}
		if p.Java {
			if j := javaVersion(v.Version); j != "" && v.LessThan == "" && v.LessThanOrEqual == "" {
				out = append(out, Range{Eq: j})
			}
			continue
		}
		from := whole(v.Version)
		if from != "" && CompareVersions(from, "0") == 0 {
			from = ""
		}
		switch lt, le := whole(v.LessThan), whole(v.LessThanOrEqual); {
		case lt != "":
			out = append(out, Range{From: from, Lt: lt})
		case le != "":
			out = append(out, Range{From: from, Le: le})
		case strings.TrimSpace(v.LessThan) != "" || strings.TrimSpace(v.LessThanOrEqual) != "":
			// An end that is not a version ("*", a web address): not read.
		case from != "":
			out = append(out, Range{Eq: from})
		default:
			// ">= 4.0.0, < 4.0.6", "< 2.39.4", "<= 1.1.5"
			var r Range
			good := strings.TrimSpace(v.Version) != ""
			for _, part := range strings.Split(v.Version, ",") {
				m := exprRe.FindStringSubmatch(strings.TrimSpace(part))
				if m == nil || whole(m[2]) == "" {
					good = false
					break
				}
				switch n := whole(m[2]); m[1] {
				case "<":
					r.Lt = n
				case "<=":
					r.Le = n
				case ">=":
					r.From = n
				default:
					r.Eq = n
				}
			}
			if good && (r.Eq != "") != (r.Lt != "" || r.Le != "") && !(r.Eq != "" && r.From != "") {
				if r.From != "" && CompareVersions(r.From, "0") == 0 {
					r.From = ""
				}
				out = append(out, r)
			}
		}
	}
	return id, out
}

func uniqRanges(in []Range) []Range {
	seen := map[Range]bool{}
	var out []Range
	for _, r := range in {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// productHeader is the first line of the index.
type productHeader struct {
	Catalog int `json:"catalog"`
}

func encodeProducts(list []ProductCVE) []byte {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Product != list[j].Product {
			return list[i].Product < list[j].Product
		}
		return list[i].CVE < list[j].CVE
	})
	var b strings.Builder
	h, _ := json.Marshal(productHeader{productCatalog})
	b.Write(h)
	b.WriteByte('\n')
	for _, c := range list {
		line, _ := json.Marshal(c)
		b.Write(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// ParseProductIndex reads the index. Every value is checked again: the index
// is a file in the data folder like any other. An index made for another
// catalog is refused, so it is made again.
func ParseProductIndex(r io.Reader) (*Products, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	if !sc.Scan() {
		return nil, errors.New("product index: empty")
	}
	var h productHeader
	if json.Unmarshal(sc.Bytes(), &h) != nil || h.Catalog != productCatalog {
		return nil, errors.New("product index: made for another list of programs")
	}
	out := &Products{by: map[string][]ProductCVE{}}
	for sc.Scan() {
		var c ProductCVE
		if json.Unmarshal(sc.Bytes(), &c) != nil || !ssvcNameRe.MatchString(c.CVE) {
			continue
		}
		if _, ok := ProductByID(c.Product); !ok {
			continue
		}
		var keep []Range
		for _, g := range c.Ranges {
			ok := g != (Range{})
			for _, v := range []string{g.From, g.Lt, g.Le, g.Eq} {
				ok = ok && (v == "" || whole(v) == v)
			}
			if ok {
				keep = append(keep, g)
			}
		}
		if len(keep) == 0 {
			continue
		}
		c.Ranges = keep
		c.Title = firstRunes(Clean(c.Title), 200)
		if !severityW[c.Severity] {
			c.Severity = ""
		}
		out.by[c.Product] = append(out.by[c.Product], c)
		out.n++
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func firstRunes(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}
