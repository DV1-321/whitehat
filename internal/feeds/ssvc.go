package feeds

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"whitehat/internal/safefile"
)

// CISA's Vulnrichment adds, to the public record of a CVE, CISA's own SSVC
// decision points: whether the weakness is being exploited, whether a public
// proof of concept exists, whether an attack can be automated, and how much
// an attacker gains. KEV says "used in real attacks"; this says the step
// before that, "an exploit is public", which KEV does not.
//
// The archive is every record of the repository (about 115 MB). whitehat
// reads it once after a download and keeps a small index of the three values
// per CVE, so an assessment does not unpack it again.

const (
	ssvcFile  = "ssvc/vulnrichment.tar.gz"
	ssvcIndex = "ssvc/index.csv"
	// maxSSVC caps what the archive may unpack to. It is about 1.5 GB today.
	maxSSVC = 16 << 30
)

// SSVCSource is CISA's Vulnrichment repository, as one archive.
func SSVCSource() Source {
	return Source{
		Key:        "ssvc",
		URLs:       []string{"https://codeload.github.com/cisagov/vulnrichment/tar.gz/refs/heads/develop"},
		File:       ssvcFile,
		License:    "CC0 1.0 (public domain dedication)",
		LicenseURL: "https://github.com/cisagov/vulnrichment",
		Terms:      "Published by CISA under CC0; free to use and redistribute.",
		MaxBytes:   1 << 30,
		Validate: func(p string) error {
			_, err := readSSVCArchive(p)
			return err
		},
	}
}

// SSVCEntry is CISA's decision points for one CVE. A value CISA did not give,
// or one that is not among the words below, is "".
type SSVCEntry struct {
	Exploitation string // none, poc (a public proof of concept exists) or active
	Automatable  string // yes or no
	Impact       string // partial or total
}

// SSVC holds the decision points per CVE.
type SSVC struct {
	m map[string]SSVCEntry
}

// Get returns CISA's decision points for a CVE.
func (s *SSVC) Get(cve string) (SSVCEntry, bool) {
	if s == nil {
		return SSVCEntry{}, false
	}
	e, ok := s.m[strings.ToUpper(cve)]
	return e, ok
}

// Len is the number of CVEs with decision points.
func (s *SSVC) Len() int {
	if s == nil {
		return 0
	}
	return len(s.m)
}

var (
	ssvcNameRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,9}$`)
	ssvcWords  = map[string]map[string]bool{
		"exploitation":     {"none": true, "poc": true, "active": true},
		"automatable":      {"yes": true, "no": true},
		"technical impact": {"partial": true, "total": true},
	}
)

// word keeps a value only when it is one of the words SSVC defines for that
// decision point. Anything else in the file is dropped, not passed on.
func ssvcWord(point, v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if ssvcWords[point][v] {
		return v
	}
	return ""
}

type limited struct {
	r    io.Reader
	left int64
}

func (l *limited) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, errors.New("the archive unpacks to more than 16 GB; refused")
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

// readSSVCArchive reads every CVE record of the archive and keeps its SSVC
// decision points. Nothing is written to disk: the archive is only read.
func readSSVCArchive(p string) (*SSVC, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("SSVC: not gzip: %w", err)
	}
	defer zr.Close()
	tr := tar.NewReader(&limited{r: zr, left: maxSSVC})
	out := &SSVC{m: map[string]SSVCEntry{}}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("SSVC: %w", err)
		}
		// The name is used only to tell which CVE the record is of. No file
		// is ever created from it.
		base := path.Base(h.Name)
		id := strings.ToUpper(strings.TrimSuffix(base, ".json"))
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(base, ".json") || !ssvcNameRe.MatchString(id) || h.Size > 8<<20 {
			continue
		}
		var rec struct {
			Containers struct {
				ADP []struct {
					Metrics []struct {
						Other struct {
							Type    string `json:"type"`
							Content struct {
								Options []map[string]string `json:"options"`
							} `json:"content"`
						} `json:"other"`
					} `json:"metrics"`
				} `json:"adp"`
			} `json:"containers"`
		}
		if json.NewDecoder(tr).Decode(&rec) != nil {
			continue
		}
		var e SSVCEntry
		for _, a := range rec.Containers.ADP {
			for _, m := range a.Metrics {
				if !strings.EqualFold(m.Other.Type, "ssvc") {
					continue
				}
				for _, o := range m.Other.Content.Options {
					for k, v := range o {
						switch k = strings.ToLower(strings.TrimSpace(k)); k {
						case "exploitation":
							e.Exploitation = ssvcWord(k, v)
						case "automatable":
							e.Automatable = ssvcWord(k, v)
						case "technical impact":
							e.Impact = ssvcWord(k, v)
						}
					}
				}
			}
		}
		if e != (SSVCEntry{}) {
			out.m[id] = e
		}
	}
	if len(out.m) < 1000 {
		return nil, fmt.Errorf("SSVC: only %d records with decision points; expected far more", len(out.m))
	}
	return out, nil
}

// writeSSVCIndex writes the small index an assessment reads.
func (s *Store) writeSSVCIndex(x *SSVC) error {
	ids := make([]string, 0, len(x.m))
	for id := range x.m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	b.WriteString("cve,exploitation,automatable,impact\n")
	for _, id := range ids {
		e := x.m[id]
		b.WriteString(id + "," + e.Exploitation + "," + e.Automatable + "," + e.Impact + "\n")
	}
	p := s.path(ssvcIndex)
	if err := os.MkdirAll(pathDir(p), 0o750); err != nil {
		return err
	}
	return safefile.Write(p, []byte(b.String()), 0o640)
}

// ParseSSVCIndex reads the index. Every value is checked again: the index is
// a file in the data folder like any other.
func ParseSSVCIndex(r io.Reader) (*SSVC, error) {
	out := &SSVC{m: map[string]SSVCEntry{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	header := false
	for sc.Scan() {
		f := strings.Split(strings.TrimSpace(sc.Text()), ",")
		if !header {
			if len(f) != 4 || f[0] != "cve" {
				return nil, errors.New("SSVC index: unexpected header")
			}
			header = true
			continue
		}
		if len(f) != 4 || !ssvcNameRe.MatchString(f[0]) {
			continue
		}
		e := SSVCEntry{ssvcWord("exploitation", f[1]), ssvcWord("automatable", f[2]), ssvcWord("technical impact", f[3])}
		if e != (SSVCEntry{}) {
			out.m[f[0]] = e
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("SSVC index: %w", err)
	}
	if !header {
		return nil, errors.New("SSVC index: empty")
	}
	return out, nil
}

// syncSSVCIndex makes the index when the archive is newer than it, or when
// there is none. x is what the download's validation already read, if any.
func (s *Store) syncSSVCIndex(x *SSVC) error {
	a, err := os.Stat(s.path(ssvcFile))
	if err != nil {
		return nil // no archive, nothing to index
	}
	if i, err := os.Stat(s.path(ssvcIndex)); err == nil && x == nil && !i.ModTime().Before(a.ModTime()) {
		return nil
	}
	if x == nil {
		if x, err = readSSVCArchive(s.path(ssvcFile)); err != nil {
			return err
		}
	}
	return s.writeSSVCIndex(x)
}

func pathDir(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[:i]
	}
	return "."
}
