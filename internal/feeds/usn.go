package feeds

import (
	"bufio"
	"compress/bzip2"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// Ubuntu's own security notices (USN): what Canonical fixed in one Ubuntu
// release, and the version of each package that has the fix. Canonical
// publishes them as one small OVAL file for each release and names that file
// as the way to find the patches a computer is missing
// (https://documentation.ubuntu.com/security/security-updates/oval/). The
// files of all releases together are about 10 MB, and one that did not change
// is not downloaded again, so every installation fetches them with the other
// threat data and nobody has to ask for them.
//
// They say nothing about a weakness Canonical has not fixed yet.

// ubuntuReleases are the releases whitehat fetches the notices of. The older
// ones still get fixes, through Ubuntu Pro. A release Canonical no longer
// publishes keeps its last copy.
var ubuntuReleases = []struct{ version, name string }{
	{"14.04", "trusty"}, {"16.04", "xenial"}, {"18.04", "bionic"}, {"20.04", "focal"},
	{"22.04", "jammy"}, {"24.04", "noble"}, {"25.04", "plucky"}, {"25.10", "questing"},
	{"26.04", "resolute"}, {"26.10", "stonking"},
}

// UbuntuName is the name Canonical files a release under (noble for 24.04),
// or "" for one this whitehat does not know.
func UbuntuName(version string) string {
	for _, r := range ubuntuReleases {
		if r.version == version {
			return r.name
		}
	}
	return ""
}

// USNSource is Canonical's file of the notices for one release, by its name.
func USNSource(release string) Source {
	return Source{
		Key:        "usn/" + release,
		URLs:       []string{"https://security-metadata.canonical.com/oval/com.ubuntu." + release + ".usn.oval.xml.bz2"},
		File:       "usn/" + release + ".usn.oval.xml.bz2",
		License:    "CC-BY-SA 4.0 (Canonical)",
		LicenseURL: "https://security-metadata.canonical.com/oval/LICENSE",
		Terms:      "Attribution and share-alike apply if redistributed; this project does not redistribute it.",
		MaxBytes:   64 << 20,
		Validate: func(p string) error {
			_, err := readUSN(context.Background(), p, release)
			return err
		},
	}
}

// USN is one notice, as far as the assessor uses it.
type USN struct {
	ID       string // USN-6663-3
	Title    string // "OpenSSL vulnerabilities"
	Severity string // Canonical's word, in lower case; "" when it gives none
	// Issued is the day it came out; the zero time when the file does not say.
	// A notice about a kernel does not say whether the fix comes only with
	// Ubuntu Pro. Its day does: after a release's free updates ended, all do.
	Issued time.Time
	CVEs   []string
	Fixes  []USNFix
}

// USNFix is one thing a notice fixed: packages, which have the fix from the
// version Fixed on, or the running kernel.
type USNFix struct {
	Packages []string // the names of the installed packages it is about
	Fixed    string
	Pro      bool // the fixed version comes only with Ubuntu Pro
	// For a kernel: its name in the notice ("linux", "linux-raspi") and what
	// the release of a running one looks like. Fixed is then the release from
	// which on it has the fix, as "0:6.8.0-35".
	Kernel  string
	Running *regexp.Regexp
}

// kernelRe takes from the release of a running kernel (6.8.0-31-generic) the
// part Canonical compares.
var kernelRe = regexp.MustCompile(`^(\d[\d.]*-\d+)(?:-[\w-]+)?$`)

// KernelVersion is the version of a running kernel in the form USNFix.Fixed
// has for one, or "" for a release that is not of Ubuntu's making.
func KernelVersion(release string) string {
	if m := kernelRe.FindStringSubmatch(release); m != nil {
		return "0:" + m[1]
	}
	return ""
}

// UbuntuNotices reads the notices of one release. The error says when they
// were not downloaded.
func (d *Data) UbuntuNotices(ctx context.Context, release string) ([]USN, error) {
	path, ok := d.USNFiles[release]
	if !ok {
		return nil, fmt.Errorf("Ubuntu's notices for %s are not downloaded", release)
	}
	if n, ok := d.usn[release]; ok {
		return n, nil
	}
	n, err := readUSN(ctx, path, release)
	if err != nil {
		return nil, err
	}
	if d.usn == nil {
		d.usn = map[string][]USN{}
	}
	d.usn[release] = n
	return n, nil
}

func readUSN(ctx context.Context, path, release string) ([]USN, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Packed, as Canonical serves it, unless something on the way unpacked it.
	in := bufio.NewReader(f)
	var r io.Reader = in
	if head, _ := in.Peek(3); string(head) == "BZh" {
		r = bzip2.NewReader(in)
	}
	n, err := ParseUSN(ctx, &capped{r: r, left: maxUnpacked}, release)
	if err != nil {
		return nil, fmt.Errorf("Ubuntu's notices for %s: %w", release, err)
	}
	return n, nil
}

// The parts of the OVAL file that are read. A definition (a notice) names
// tests; a test ties an object (the packages, or the running kernel) to a
// state (older than a version, or a pattern).
type (
	ovalDef struct {
		Class string `xml:"class,attr"`
		Title string `xml:"metadata>title"`
		Refs  []struct {
			Source string `xml:"source,attr"`
			ID     string `xml:"ref_id,attr"`
		} `xml:"metadata>reference"`
		Severity string `xml:"metadata>advisory>severity"`
		Issued   struct {
			Date string `xml:"date,attr"`
		} `xml:"metadata>advisory>issued"`
		Criteria ovalCriteria `xml:"criteria"`
	}
	ovalCriteria struct {
		Operator string          `xml:"operator,attr"`
		Negate   bool            `xml:"negate,attr"`
		Tests    []ovalCriterion `xml:"criterion"`
		Criteria []ovalCriteria  `xml:"criteria"`
	}
	ovalCriterion struct {
		Test    string `xml:"test_ref,attr"`
		Comment string `xml:"comment,attr"`
		Negate  bool   `xml:"negate,attr"`
	}
	ovalTest struct {
		ID     string `xml:"id,attr"`
		Object struct {
			Ref string `xml:"object_ref,attr"`
		} `xml:"object"`
		State struct {
			Ref string `xml:"state_ref,attr"`
		} `xml:"state"`
	}
	ovalValue struct {
		Operation string `xml:"operation,attr"`
		Text      string `xml:",chardata"`
	}
)

// ovalFile holds what the notices' tests refer to, by its ID.
type ovalFile struct {
	pkgTests, kernelTests, versionTests map[string]ovalTest
	names                               map[string]string // object -> the variable with its package names
	versions                            map[string]string // state -> the version from which on it is fixed
	running                             map[string]*regexp.Regexp
	lists                               map[string][]string // variable -> package names
}

var (
	debNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
	debVersionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+:~-]{0,127}$`)
	usnTitleRe   = regexp.MustCompile(`^(USN-\d{1,6}-\d{1,3}) -- (.+)$`)
	// pocketRe finds where a fix is published, in the words of a test:
	// "cjson source package in esm-apps/noble, is affected …". A place with
	// "esm" in its name is Ubuntu Pro's.
	pocketRe = regexp.MustCompile(` source package in (\S+), is `)
	flavorRe = regexp.MustCompile(`^'([a-z0-9][a-z0-9+.-]*)' kernel in `)
)

// ParseUSN reads the notices of one release from Canonical's OVAL file. It
// refuses a file that is not that release's.
func ParseUSN(ctx context.Context, r io.Reader, release string) ([]USN, error) {
	x := ovalFile{
		pkgTests: map[string]ovalTest{}, kernelTests: map[string]ovalTest{}, versionTests: map[string]ovalTest{},
		names: map[string]string{}, versions: map[string]string{}, running: map[string]*regexp.Regexp{}, lists: map[string][]string{},
	}
	var defs []ovalDef
	rightOne := false
	dec := xml.NewDecoder(r)
	for n := 0; ; n++ {
		if n%4096 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if el.Name.Local == "definition" {
			var d ovalDef
			if err := dec.DecodeElement(&d, &el); err != nil {
				return nil, err
			}
			switch d.Class {
			case "inventory":
				rightOne = rightOne || strings.Contains(d.Title, "("+release+")")
			case "patch":
				defs = append(defs, d)
			}
			continue
		}
		if err := x.take(dec, el); err != nil {
			return nil, err
		}
	}
	if !rightOne {
		return nil, fmt.Errorf("the file is not about %s", release)
	}
	var out []USN
	for _, d := range defs {
		// Notices about live kernel patches (LSN) repeat a kernel notice.
		m := usnTitleRe.FindStringSubmatch(strings.TrimSpace(Clean(d.Title)))
		if m == nil {
			continue
		}
		u := USN{ID: m[1], Title: m[2], Severity: strings.ToLower(strings.TrimSpace(Clean(d.Severity)))}
		if u.Severity == "none" {
			u.Severity = ""
		}
		// "2025-03-21" or "2025-10-16T15:11:14Z", by the age of the file.
		if day := d.Issued.Date; len(day) >= 10 {
			u.Issued, _ = time.Parse("2006-01-02", day[:10])
		}
		for _, ref := range d.Refs {
			if c := cveRe.FindString(ref.ID); ref.Source == "CVE" && c == ref.ID {
				u.CVEs = append(u.CVEs, c)
			}
		}
		if x.fixes(d.Criteria, &u.Fixes); len(u.Fixes) > 0 {
			out = append(out, u)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the file has no notices that whitehat can read")
	}
	return out, nil
}

// take keeps one element of the tests, objects, states and variables.
func (x *ovalFile) take(dec *xml.Decoder, el xml.StartElement) error {
	id := ""
	for _, a := range el.Attr {
		if a.Name.Local == "id" {
			id = a.Value
		}
	}
	switch el.Name.Local {
	case "dpkginfo_test", "uname_test", "variable_test":
		var t ovalTest
		if err := dec.DecodeElement(&t, &el); err != nil {
			return err
		}
		switch el.Name.Local {
		case "dpkginfo_test":
			x.pkgTests[id] = t
		case "uname_test":
			x.kernelTests[id] = t
		default:
			x.versionTests[id] = t
		}
	case "dpkginfo_object":
		var o struct {
			Name struct {
				Var string `xml:"var_ref,attr"`
			} `xml:"name"`
		}
		if err := dec.DecodeElement(&o, &el); err != nil {
			return err
		}
		x.names[id] = o.Name.Var
	case "dpkginfo_state", "variable_state":
		var s struct {
			EVR   ovalValue `xml:"evr"`
			Value ovalValue `xml:"value"`
		}
		if err := dec.DecodeElement(&s, &el); err != nil {
			return err
		}
		v := s.EVR
		if el.Name.Local == "variable_state" {
			v = s.Value
		}
		if t := strings.TrimSpace(v.Text); v.Operation == "less than" && debVersionRe.MatchString(t) {
			x.versions[id] = t
		}
	case "uname_state":
		var s struct {
			Release ovalValue `xml:"os_release"`
		}
		if err := dec.DecodeElement(&s, &el); err != nil {
			return err
		}
		if t := strings.TrimSpace(s.Release.Text); s.Release.Operation == "pattern match" && t != "" && len(t) < 1000 {
			if re, err := regexp.Compile(t); err == nil {
				x.running[id] = re
			}
		}
	case "constant_variable":
		var v struct {
			Values []string `xml:"value"`
		}
		if err := dec.DecodeElement(&v, &el); err != nil {
			return err
		}
		for _, n := range v.Values {
			if n = strings.TrimSpace(n); debNameRe.MatchString(n) {
				x.lists[id] = append(x.lists[id], n)
			}
		}
	}
	return nil
}

// fixes adds what a notice's criteria name: packages below a version, and a
// kernel that is both of a kind and below a version. Anything else is left
// out, so a form that is not known claims nothing.
func (x *ovalFile) fixes(c ovalCriteria, out *[]USNFix) {
	if c.Negate {
		return
	}
	var running *regexp.Regexp
	kernel, below := "", ""
	for _, t := range c.Tests {
		if t.Negate {
			continue
		}
		if p, ok := x.pkgTests[t.Test]; ok {
			f := USNFix{Packages: x.lists[x.names[p.Object.Ref]], Fixed: x.versions[p.State.Ref]}
			if len(f.Packages) == 0 || f.Fixed == "" {
				continue
			}
			if m := pocketRe.FindStringSubmatch(t.Comment); m != nil {
				f.Pro = strings.Contains(m[1], "esm")
			}
			f.Pro = f.Pro || strings.Contains(f.Fixed, "esm")
			*out = append(*out, f)
			continue
		}
		if k, ok := x.kernelTests[t.Test]; ok {
			running = x.running[k.State.Ref]
		}
		if v, ok := x.versionTests[t.Test]; ok {
			below, kernel = x.versions[v.State.Ref], "linux"
			if m := flavorRe.FindStringSubmatch(t.Comment); m != nil {
				kernel = m[1]
			}
		}
	}
	if c.Operator == "AND" && running != nil && below != "" {
		*out = append(*out, USNFix{Kernel: kernel, Running: running, Fixed: below})
	}
	for _, in := range c.Criteria {
		x.fixes(in, out)
	}
}
