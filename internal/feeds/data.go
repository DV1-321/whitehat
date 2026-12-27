package feeds

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Clean replaces control characters (line breaks included) with spaces.
// Feed text is data from outside: it ends up in reports and in the model's
// input, and a line break there could start a heading or a new instruction.
func Clean(s string) string {
	if strings.IndexFunc(s, unicode.IsControl) < 0 {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

func (r *OSVRecord) clean() {
	r.ID, r.Summary, r.Details = Clean(r.ID), Clean(r.Summary), Clean(r.Details)
	for i := range r.Aliases {
		r.Aliases[i] = Clean(r.Aliases[i])
	}
	for i := range r.Upstream {
		r.Upstream[i] = Clean(r.Upstream[i])
	}
	for i := range r.Affected {
		a := &r.Affected[i]
		a.Package.Ecosystem, a.Package.Name = Clean(a.Package.Ecosystem), Clean(a.Package.Name)
		for j := range a.Versions {
			a.Versions[j] = Clean(a.Versions[j])
		}
		for _, rg := range a.Ranges {
			for _, e := range rg.Events {
				for k, v := range e {
					e[k] = Clean(v)
				}
			}
		}
	}
}

// KEV is CISA's catalog of vulnerabilities known to be exploited in the wild.
type KEV struct {
	Title           string     `json:"title"`
	CatalogVersion  string     `json:"catalogVersion"`
	DateReleased    string     `json:"dateReleased"`
	Count           int        `json:"count"`
	Vulnerabilities []KEVEntry `json:"vulnerabilities"`
	byCVE           map[string]*KEVEntry
}

// KEVEntry is one catalog entry.
type KEVEntry struct {
	CVE              string   `json:"cveID"`
	Vendor           string   `json:"vendorProject"`
	Product          string   `json:"product"`
	Name             string   `json:"vulnerabilityName"`
	DateAdded        string   `json:"dateAdded"`
	ShortDescription string   `json:"shortDescription"`
	RequiredAction   string   `json:"requiredAction"`
	DueDate          string   `json:"dueDate"`
	Ransomware       string   `json:"knownRansomwareCampaignUse"`
	Notes            string   `json:"notes"`
	CWEs             []string `json:"cwes"`
}

// Get returns the KEV entry for a CVE.
func (k *KEV) Get(cve string) (*KEVEntry, bool) {
	if k == nil {
		return nil, false
	}
	e, ok := k.byCVE[strings.ToUpper(cve)]
	return e, ok
}

// EPSS holds one day's exploit-prediction scores.
type EPSS struct {
	ModelVersion string
	ScoreDate    string
	scores       map[string]EPSSScore
}

// EPSSScore is the probability of exploitation in the next 30 days and its percentile.
type EPSSScore struct {
	Score      float64
	Percentile float64
}

// Get returns the EPSS score for a CVE.
func (e *EPSS) Get(cve string) (EPSSScore, bool) {
	if e == nil {
		return EPSSScore{}, false
	}
	s, ok := e.scores[strings.ToUpper(cve)]
	return s, ok
}

// Len is the number of scored CVEs.
func (e *EPSS) Len() int {
	if e == nil {
		return 0
	}
	return len(e.scores)
}

func parseEPSSCSV(r io.Reader) (*EPSS, error) {
	e := &EPSS{scores: map[string]EPSSScore{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	header := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			for _, kv := range strings.Split(strings.TrimPrefix(line, "#"), ",") {
				k, v, _ := strings.Cut(kv, ":")
				switch strings.TrimSpace(k) {
				case "model_version":
					e.ModelVersion = strings.TrimSpace(v)
				case "score_date":
					e.ScoreDate = strings.TrimSpace(v)
				}
			}
			continue
		}
		f := strings.Split(line, ",")
		if !header {
			if len(f) < 3 || strings.ToLower(f[0]) != "cve" {
				return nil, fmt.Errorf("EPSS: unexpected header %q", line)
			}
			header = true
			continue
		}
		if len(f) < 3 {
			continue
		}
		s, err1 := strconv.ParseFloat(f[1], 64)
		p, err2 := strconv.ParseFloat(f[2], 64)
		if err1 != nil || err2 != nil || !(s >= 0 && s <= 1) || !(p >= 0 && p <= 1) {
			continue // also "NaN", which no comparison would ever rank
		}
		e.scores[strings.ToUpper(f[0])] = EPSSScore{Score: s, Percentile: p}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("EPSS: %w", err)
	}
	if !header {
		return nil, fmt.Errorf("EPSS: no header line")
	}
	return e, nil
}

// OSVRecord is the part of an OSV advisory the assessor uses.
type OSVRecord struct {
	ID        string        `json:"id"`
	Modified  string        `json:"modified"`
	Published string        `json:"published"`
	Withdrawn string        `json:"withdrawn"`
	Aliases   []string      `json:"aliases"`
	Upstream  []string      `json:"upstream"`
	Related   []string      `json:"related"`
	Summary   string        `json:"summary"`
	Details   string        `json:"details"`
	Affected  []OSVAffected `json:"affected"`
}

// OSVAffected is one affected package entry.
type OSVAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		Purl      string `json:"purl"`
	} `json:"package"`
	Ranges []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
	Versions          []string       `json:"versions"`
	EcosystemSpecific map[string]any `json:"ecosystem_specific"`
	DatabaseSpecific  map[string]any `json:"database_specific"`
}

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// CVEs returns the CVE identifiers an OSV record refers to.
func (r *OSVRecord) CVEs() []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		for _, m := range cveRe.FindAllString(strings.ToUpper(s), -1) {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	add(r.ID)
	for _, a := range r.Aliases {
		add(a)
	}
	for _, a := range r.Upstream {
		add(a)
	}
	sort.Strings(out)
	return out
}

// Match evaluates whether version of name in ecosystem is affected, following
// the OSV schema's evaluation rules for ECOSYSTEM ranges. It returns the
// smallest fixed version above the installed one when there is one, and the
// Debian urgency when the record carries it.
func (r *OSVRecord) Match(ecosystem, name, version string, cmp func(a, b string) int) (affected bool, fixed string, urgency string) {
	for _, a := range r.Affected {
		if a.Package.Ecosystem != ecosystem || a.Package.Name != name {
			continue
		}
		for _, v := range a.Versions {
			if v == version {
				affected = true
			}
		}
		for _, rg := range a.Ranges {
			// Go's advisories give their ranges as semantic versions; the
			// evaluation is the same and cmp is the caller's.
			if rg.Type != "ECOSYSTEM" && rg.Type != "SEMVER" {
				continue
			}
			type ev struct{ kind, v string }
			var evs []ev
			for _, e := range rg.Events {
				for k, v := range e {
					evs = append(evs, ev{k, v})
				}
			}
			sort.SliceStable(evs, func(i, j int) bool {
				vi, vj := evs[i].v, evs[j].v
				if vi == "0" {
					return vj != "0"
				}
				if vj == "0" {
					return false
				}
				c := cmp(vi, vj)
				if c == 0 {
					return evs[i].kind != "introduced" && evs[j].kind == "introduced"
				}
				return c < 0
			})
			in := false
			for _, e := range evs {
				switch e.kind {
				case "introduced":
					if e.v == "0" || cmp(version, e.v) >= 0 {
						in = true
					}
				case "fixed":
					if cmp(version, e.v) >= 0 {
						in = false
					} else if in && (fixed == "" || cmp(e.v, fixed) < 0) {
						fixed = e.v
					}
				case "last_affected":
					if cmp(version, e.v) > 0 {
						in = false
					}
				}
			}
			if in {
				affected = true
			}
		}
		urgency = urgencyOf(a.EcosystemSpecific)
		if urgency == "" {
			urgency = urgencyOf(a.DatabaseSpecific)
		}
	}
	if !affected {
		fixed = ""
	}
	return affected, fixed, urgency
}

func urgencyOf(m map[string]any) string {
	for _, k := range []string{"urgency", "priority", "severity"} {
		if v, ok := m[k].(string); ok && v != "" {
			return strings.ToLower(v)
		}
	}
	return ""
}

// Data is everything loaded from the store for one assessment.
type Data struct {
	KEV      *KEV
	EPSS     *EPSS
	SSVC     *SSVC      // nil when CISA's decision points are not downloaded
	Products *Products  // the CVE records about installed programs; nil when not indexed
	MSRC     []*MSRCDoc // newest first
	OSVZips  map[string]string
	USNFiles map[string]string // Ubuntu's notices: release (noble) -> file
	Metas    map[string]Meta
	Problems []string

	usn map[string][]USN // what UbuntuNotices read
}

// LoadOptions limit what is read.
type LoadOptions struct {
	MSRCMonths int
}

// Load reads whatever the store holds. Missing or broken sources are listed in
// Problems; the assessment carries on without them and says so.
func (s *Store) Load(opt LoadOptions) *Data {
	if opt.MSRCMonths <= 0 {
		opt.MSRCMonths = 6
	}
	d := &Data{OSVZips: map[string]string{}, USNFiles: map[string]string{}, Metas: map[string]Meta{}}
	if metas, err := s.AllMeta(); err == nil {
		for _, m := range metas {
			d.Metas[m.Source] = m
		}
	}
	if f, err := os.Open(s.path(KEVSource().File)); err == nil {
		if k, err := ParseKEV(f); err == nil {
			d.KEV = k
		} else {
			d.Problems = append(d.Problems, err.Error())
		}
		f.Close()
	} else {
		d.Problems = append(d.Problems, "KEV catalog not downloaded")
	}
	if f, err := os.Open(s.path(EPSSSource().File)); err == nil {
		if e, err := ParseEPSS(f); err == nil {
			d.EPSS = e
		} else {
			d.Problems = append(d.Problems, err.Error())
		}
		f.Close()
	} else {
		d.Problems = append(d.Problems, "EPSS scores not downloaded")
	}
	// The records about installed programs come from the same archive as the
	// SSVC decision points. An index made by an older whitehat, or none, is
	// made now from the archive already here: no download.
	if !s.productIndexCurrent() {
		if err := s.syncSSVCIndex(nil); err != nil {
			d.Problems = append(d.Problems, "CVE records about installed programs: "+err.Error())
		}
	}
	// CISA's SSVC decision points only add to the order findings are listed
	// in, so a folder without them is not a problem worth a line.
	if f, err := os.Open(s.path(ssvcIndex)); err == nil {
		if x, err := ParseSSVCIndex(f); err == nil {
			d.SSVC = x
		} else {
			d.Problems = append(d.Problems, err.Error())
		}
		f.Close()
	}
	if f, err := os.Open(s.path(productIndex)); err == nil {
		if x, err := ParseProductIndex(f); err == nil {
			d.Products = x
		} else {
			d.Problems = append(d.Problems, err.Error())
		}
		f.Close()
	}
	for _, eco := range []string{"Debian", "Go"} {
		src, _ := OSVSource(eco)
		if _, err := os.Stat(s.path(src.File)); err == nil {
			d.OSVZips[eco] = s.path(src.File)
		}
	}
	for _, u := range ubuntuReleases {
		if p := s.path(USNSource(u.name).File); fileThere(p) {
			d.USNFiles[u.name] = p
		}
	}
	for i, id := range s.msrcDocs() {
		if i >= opt.MSRCMonths {
			break
		}
		doc, err := ParseMSRCFile(s.path("msrc/" + id + ".json"))
		if err != nil {
			d.Problems = append(d.Problems, fmt.Sprintf("MSRC %s: %v", id, err))
			continue
		}
		d.MSRC = append(d.MSRC, doc)
	}
	return d
}

func fileThere(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// OSVRecords streams an ecosystem archive and keeps the records for which
// keep(ecosystem, package) is true for at least one affected entry.
func (d *Data) OSVRecords(ctx context.Context, eco string, keep func(ecosystem, name string) bool) ([]*OSVRecord, error) {
	path, ok := d.OSVZips[eco]
	if !ok {
		return nil, fmt.Errorf("OSV %s archive not downloaded", eco)
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	var out []*OSVRecord
	for i, f := range zr.File {
		if i%2000 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !strings.HasSuffix(f.Name, ".json") || f.UncompressedSize64 > 16<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		var r OSVRecord
		err = json.NewDecoder(rc).Decode(&r)
		rc.Close()
		if err != nil || r.Withdrawn != "" {
			continue
		}
		r.clean()
		for _, a := range r.Affected {
			if keep(a.Package.Ecosystem, a.Package.Name) {
				rec := r
				out = append(out, &rec)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Age is how long ago a source was last fetched successfully.
func (d *Data) Age(source string, now time.Time) (time.Duration, bool) {
	m, ok := d.Metas[source]
	if !ok || m.FetchedAt.IsZero() {
		return 0, false
	}
	return now.Sub(m.FetchedAt), true
}

func (s *Store) msrcDocs() []string {
	entries, err := os.ReadDir(filepath.Join(s.Dir, "msrc"))
	if err != nil {
		return nil
	}
	type doc struct {
		id string
		t  time.Time
	}
	var docs []doc
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".meta.json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if t, err := time.Parse("2006-Jan", id); err == nil {
			docs = append(docs, doc{id, t})
		}
	}
	sort.Slice(docs, func(i, j int) bool { return docs[i].t.After(docs[j].t) })
	out := make([]string, len(docs))
	for i, d := range docs {
		out[i] = d.id
	}
	return out
}
