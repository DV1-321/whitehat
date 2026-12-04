package feeds

import (
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// The license and terms recorded with each download. These describe the data,
// not this program. The rule for redistribution is simple: this project ships
// fetchers, never the fetched data; each installation downloads its own copy.

// KEVSource is CISA's Known Exploited Vulnerabilities catalog.
func KEVSource() Source {
	return Source{
		Key: "kev",
		URLs: []string{
			"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
			// CISA's own mirror, kept in sync with cisa.gov within minutes.
			"https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
		},
		File:       "kev/known_exploited_vulnerabilities.json",
		License:    "CC0 1.0 (public domain dedication)",
		LicenseURL: "https://github.com/cisagov/kev-data",
		Terms:      "Published by CISA under CC0; free to use and redistribute.",
		MaxBytes:   64 << 20,
		Accept:     "application/json",
		Validate: func(p string) error {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			k, err := ParseKEV(f)
			if err != nil {
				return err
			}
			if len(k.Vulnerabilities) < 100 {
				return fmt.Errorf("only %d entries; expected well over 100", len(k.Vulnerabilities))
			}
			return nil
		},
	}
}

// EPSSSource is FIRST's Exploit Prediction Scoring System, all CVEs, daily.
func EPSSSource() Source {
	return Source{
		Key:        "epss",
		URLs:       []string{"https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"},
		File:       "epss/epss_scores-current.csv.gz",
		License:    "FIRST EPSS: published free and openly; FIRST site terms apply",
		LicenseURL: "https://www.first.org/epss/",
		Terms:      "Free and openly accessible per FIRST. Check FIRST's terms of use before redistributing scores, and credit FIRST EPSS when you publish them.",
		MaxBytes:   128 << 20,
		Validate: func(p string) error {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			e, err := ParseEPSS(f)
			if err != nil {
				return err
			}
			if len(e.scores) < 1000 {
				return fmt.Errorf("only %d scores; expected far more", len(e.scores))
			}
			return nil
		},
	}
}

// OSVSource is OSV.dev's per-ecosystem advisory archive.
func OSVSource(eco string) (Source, error) {
	var license, licenseURL, terms string
	switch eco {
	case "Debian":
		license = "Debian security tracker data converted by OSV.dev; OSV.dev does not state a license for this conversion"
		licenseURL = "https://google.github.io/osv.dev/data/"
		terms = "License not stated: use locally, do not redistribute."
	case "Ubuntu":
		license = "CC-BY-SA 4.0 (Canonical ubuntu-security-notices)"
		licenseURL = "https://github.com/canonical/ubuntu-security-notices"
		terms = "Attribution and share-alike apply if redistributed; this project does not redistribute it."
	case "Go":
		license = "CC-BY 4.0 (Go vulnerability database and GitHub Advisory Database, as published by OSV.dev)"
		licenseURL = "https://go.dev/security/vuln/database"
		terms = "Attribution applies if redistributed; this project does not redistribute it."
	default:
		return Source{}, fmt.Errorf("unsupported OSV ecosystem %q (use Debian, Ubuntu or Go)", eco)
	}
	return Source{
		Key:        "osv/" + eco,
		URLs:       []string{"https://storage.googleapis.com/osv-vulnerabilities/" + eco + "/all.zip"},
		File:       "osv/" + eco + "-all.zip",
		License:    license,
		LicenseURL: licenseURL,
		Terms:      terms,
		MaxBytes:   1 << 30,
		Validate: func(p string) error {
			zr, err := zip.OpenReader(p)
			if err != nil {
				return err
			}
			defer zr.Close()
			n := 0
			for _, f := range zr.File {
				if strings.HasSuffix(f.Name, ".json") {
					n++
				}
			}
			if n < 100 {
				return fmt.Errorf("archive has only %d records", n)
			}
			return nil
		},
	}, nil
}

const (
	msrcUpdatesURL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
	msrcDocBase    = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/"
	msrcLicense    = "Microsoft Security Update Guide data; Microsoft terms of use apply"
	msrcLicenseURL = "https://www.microsoft.com/en-us/legal/terms-of-use"
	msrcTerms      = "Public API, no key required since 2021. Use locally; do not redistribute."
)

// MSRCUpdatesSource is the list of Microsoft monthly security releases.
func MSRCUpdatesSource() Source {
	return Source{
		Key: "msrc/updates", URLs: []string{msrcUpdatesURL}, File: "msrc/updates.json",
		License: msrcLicense, LicenseURL: msrcLicenseURL, Terms: msrcTerms,
		MaxBytes: 32 << 20, Accept: "application/json",
		Validate: func(p string) error {
			_, err := readMSRCUpdates(p)
			return err
		},
	}
}

// MSRCDocSource is one monthly CVRF document, for example 2026-Nov.
func MSRCDocSource(id string) Source {
	return Source{
		Key: "msrc/" + id, URLs: []string{msrcDocBase + id}, File: "msrc/" + id + ".json",
		License: msrcLicense, LicenseURL: msrcLicenseURL, Terms: msrcTerms,
		MaxBytes: 256 << 20, Accept: "application/json",
		Validate: func(p string) error {
			d, err := ParseMSRCFile(p)
			if err != nil {
				return err
			}
			if len(d.Vulns) == 0 {
				return errors.New("document has no vulnerabilities")
			}
			return nil
		},
	}
}

// ParseKEV reads the KEV catalog JSON.
func ParseKEV(r io.Reader) (*KEV, error) {
	var k KEV
	if err := json.NewDecoder(r).Decode(&k); err != nil {
		return nil, fmt.Errorf("KEV: %w", err)
	}
	k.byCVE = make(map[string]*KEVEntry, len(k.Vulnerabilities))
	for i := range k.Vulnerabilities {
		v := &k.Vulnerabilities[i]
		v.CVE = strings.ToUpper(strings.TrimSpace(Clean(v.CVE)))
		v.Vendor, v.Product, v.Name = Clean(v.Vendor), Clean(v.Product), Clean(v.Name)
		v.DateAdded, v.DueDate, v.Ransomware = Clean(v.DateAdded), Clean(v.DueDate), Clean(v.Ransomware)
		v.ShortDescription, v.RequiredAction, v.Notes = Clean(v.ShortDescription), Clean(v.RequiredAction), Clean(v.Notes)
		k.byCVE[v.CVE] = v
	}
	return &k, nil
}

// ParseEPSS reads the gzip-compressed EPSS CSV. The first line is a comment
// carrying the model version and score date.
func ParseEPSS(r io.Reader) (*EPSS, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("EPSS: not gzip: %w", err)
	}
	defer zr.Close()
	return parseEPSSCSV(&capped{r: zr, left: maxEPSS})
}

// maxEPSS caps the unpacked EPSS file. It is about 15 MB today; a file that
// unpacks to far more is broken or hostile, not data.
const maxEPSS = 256 << 20

// capped fails a read past its limit, so an oversized file is an error and
// not a silently shortened list.
type capped struct {
	r    io.Reader
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, fmt.Errorf("unpacks to more than %d MB; refused", maxEPSS>>20)
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}
