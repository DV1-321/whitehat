package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// MSRCDoc is the part of a Microsoft monthly CVRF document the assessor uses.
type MSRCDoc struct {
	ID       string
	Title    string
	Released string
	Products map[string]string // product ID -> full product name
	Vulns    []MSRCVuln
}

// MSRCVuln is one CVE in a monthly release.
type MSRCVuln struct {
	CVE       string
	Title     string
	Exploited bool   // Microsoft's exploitability assessment says "Exploited:Yes"
	Severity  string // highest of Critical, Important, Moderate, Low
	Fixes     []MSRCFix
}

// MSRCFix is a vendor fix (a KB update) for some products.
type MSRCFix struct {
	KB          string
	URL         string
	SubType     string
	ProductIDs  []string
	FixedBuilds []string
}

type cvrfValue struct {
	Value string `json:"Value"`
}

type cvrfDoc struct {
	DocumentTitle    cvrfValue `json:"DocumentTitle"`
	DocumentTracking struct {
		Identification struct {
			ID cvrfValue `json:"ID"`
		} `json:"Identification"`
		InitialReleaseDate string `json:"InitialReleaseDate"`
		CurrentReleaseDate string `json:"CurrentReleaseDate"`
	} `json:"DocumentTracking"`
	ProductTree struct {
		FullProductName []struct {
			ProductID string `json:"ProductID"`
			Value     string `json:"Value"`
		} `json:"FullProductName"`
	} `json:"ProductTree"`
	Vulnerability []struct {
		CVE     string    `json:"CVE"`
		Title   cvrfValue `json:"Title"`
		Threats []struct {
			Type        int       `json:"Type"`
			Description cvrfValue `json:"Description"`
			ProductID   []string  `json:"ProductID"`
		} `json:"Threats"`
		Remediations []struct {
			Type        int             `json:"Type"`
			SubType     string          `json:"SubType"`
			Description cvrfValue       `json:"Description"`
			URL         string          `json:"URL"`
			ProductID   []string        `json:"ProductID"`
			FixedBuild  json.RawMessage `json:"FixedBuild"`
		} `json:"Remediations"`
	} `json:"Vulnerability"`
}

// CVRF type codes, as used by Microsoft's own MsrcSecurityUpdates module.
const (
	threatExploitStatus = 1
	threatSeverity      = 3
	remediationVendor   = 2
)

var severityRank = map[string]int{"critical": 4, "important": 3, "moderate": 2, "low": 1}

// ParseMSRCFile reads one stored CVRF document.
func ParseMSRCFile(path string) (*MSRCDoc, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseMSRC(f)
}

// ParseMSRC reads a CVRF document in Microsoft's JSON form.
func ParseMSRC(r io.Reader) (*MSRCDoc, error) {
	var c cvrfDoc
	if err := json.NewDecoder(r).Decode(&c); err != nil {
		return nil, fmt.Errorf("CVRF: %w", err)
	}
	d := &MSRCDoc{
		ID:       c.DocumentTracking.Identification.ID.Value,
		Title:    Clean(c.DocumentTitle.Value),
		Released: c.DocumentTracking.InitialReleaseDate,
		Products: map[string]string{},
	}
	for _, p := range c.ProductTree.FullProductName {
		d.Products[p.ProductID] = Clean(p.Value)
	}
	for _, v := range c.Vulnerability {
		mv := MSRCVuln{CVE: strings.ToUpper(strings.TrimSpace(Clean(v.CVE))), Title: Clean(v.Title.Value)}
		for _, t := range v.Threats {
			switch t.Type {
			case threatExploitStatus:
				if strings.Contains(strings.ReplaceAll(strings.ToLower(t.Description.Value), " ", ""), "exploited:yes") {
					mv.Exploited = true
				}
			case threatSeverity:
				s := strings.ToLower(strings.TrimSpace(t.Description.Value))
				if severityRank[s] > severityRank[strings.ToLower(mv.Severity)] {
					mv.Severity = strings.TrimSpace(Clean(t.Description.Value))
				}
			}
		}
		for _, rm := range v.Remediations {
			if rm.Type != remediationVendor {
				continue
			}
			mv.Fixes = append(mv.Fixes, MSRCFix{
				KB:          strings.TrimSpace(Clean(rm.Description.Value)),
				URL:         Clean(rm.URL),
				SubType:     Clean(rm.SubType),
				ProductIDs:  rm.ProductID,
				FixedBuilds: fixedBuilds(rm.FixedBuild),
			})
		}
		d.Vulns = append(d.Vulns, mv)
	}
	return d, nil
}

var buildRe = regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`)

// fixedBuilds accepts FixedBuild as a string or a list of strings.
func fixedBuilds(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var text string
	var list []string
	if json.Unmarshal(raw, &text) == nil {
		return buildRe.FindAllString(text, -1)
	}
	if json.Unmarshal(raw, &list) == nil {
		var out []string
		for _, s := range list {
			out = append(out, buildRe.FindAllString(s, -1)...)
		}
		return out
	}
	return nil
}

type msrcUpdates struct {
	Value []struct {
		ID                 string `json:"ID"`
		DocumentTitle      string `json:"DocumentTitle"`
		InitialReleaseDate string `json:"InitialReleaseDate"`
		CurrentReleaseDate string `json:"CurrentReleaseDate"`
	} `json:"value"`
}

var monthIDRe = regexp.MustCompile(`^\d{4}-[A-Z][a-z]{2}$`)

func readMSRCUpdates(path string) (*msrcUpdates, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var u msrcUpdates
	if err := json.Unmarshal(b, &u); err != nil {
		return nil, fmt.Errorf("MSRC updates list: %w", err)
	}
	if len(u.Value) == 0 {
		return nil, fmt.Errorf("MSRC updates list is empty")
	}
	return &u, nil
}

// selectMonths picks the newest monthly security releases from the list.
func selectMonths(u *msrcUpdates, n int, now time.Time) []struct{ ID, Current string } {
	type item struct {
		id, cur string
		t       time.Time
	}
	var items []item
	seen := map[string]bool{}
	for _, v := range u.Value {
		if !monthIDRe.MatchString(v.ID) || seen[v.ID] {
			continue
		}
		if !strings.Contains(strings.ToLower(v.DocumentTitle), "security update") {
			continue
		}
		t, err := time.Parse("2006-Jan", v.ID)
		if err != nil || t.After(now.AddDate(0, 1, 0)) {
			continue
		}
		seen[v.ID] = true
		items = append(items, item{v.ID, v.CurrentReleaseDate, t})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].t.After(items[j].t) })
	if len(items) > n {
		items = items[:n]
	}
	out := make([]struct{ ID, Current string }, len(items))
	for i, it := range items {
		out[i].ID, out[i].Current = it.id, it.cur
	}
	return out
}

func (s *Store) updateMSRC(ctx context.Context, opt UpdateOptions, run func(Source)) error {
	n := opt.MSRCMonths
	if n <= 0 {
		n = 6
	}
	run(MSRCUpdatesSource())
	u, err := readMSRCUpdates(s.path(MSRCUpdatesSource().File))
	if err != nil {
		return err // already reported by run
	}
	for _, m := range selectMonths(u, n, s.Now()) {
		src := MSRCDocSource(m.ID)
		meta, ok := s.ReadMeta(src.File)
		if _, statErr := os.Stat(s.path(src.File)); ok && statErr == nil && meta.Extra["current_release_date"] == m.Current && m.Current != "" {
			fmt.Fprintf(opt.Log, "  %-22s unchanged (revised %s)\n", src.Key, m.Current)
			// Microsoft's list says this month was not revised, so the copy is
			// current as of now: noted, or it would be called old for the age
			// of a download nobody needed to repeat.
			meta.CheckedAt, meta.LastError = s.Now(), ""
			_ = s.writeMeta(src.File, meta)
			continue
		}
		run(src)
		if meta, ok := s.ReadMeta(src.File); ok && meta.LastError == "" {
			if meta.Extra == nil {
				meta.Extra = map[string]string{}
			}
			meta.Extra["current_release_date"] = m.Current
			_ = s.writeMeta(src.File, meta)
		}
	}
	return nil
}
