package feeds

import (
	"bytes"
	"strings"
	"testing"
)

// The list of releases comes from the internet: what is offered is always
// newer than what runs, and its address is built from three numbers.
func FuzzNewerRelease(f *testing.F) {
	f.Add([]byte(`[{"tag_name":"v0.3.14"},{"tag_name":"v0.4.0","draft":true},{"tag_name":"v9.9.9-evil"}]`), "0.3.13")
	f.Add([]byte(`{"message":"rate limit"}`), "0.3.13-dev")
	f.Add([]byte(strings.Repeat("0", 64)+"  whitehat-0.3.14-linux-amd64.zip\n"+strings.Repeat("f", 64)+" *whitehat-image-0.3.14\n"), "0.3.13")
	f.Fuzz(func(t *testing.T, b []byte, running string) {
		v, url, ok := newerIn(b, running)
		if !ok {
			if v != "" || url != "" {
				t.Fatal("something came with no")
			}
			return
		}
		cur, good := versionOf(running)
		got, fine := versionOf(v)
		if !good || !fine || !newer(got, cur) || url != ReleasesPage+"/tag/v"+v || strings.Trim(v, "0123456789.") != "" {
			t.Fatalf("offered %q at %q to %q", v, url, running)
		}
	})
}

// A version is not newer than another one that is newer than it.
func FuzzCompareVersions(f *testing.F) {
	f.Add("26.06", "26.6.0")
	f.Add("1.2.3", "1.10")
	f.Add("99999999999999999999", "1")
	f.Fuzz(func(t *testing.T, a, b string) {
		if CompareVersions(a, a) != 0 || CompareVersions(a, b) != -CompareVersions(b, a) {
			t.Fatalf("%q and %q", a, b)
		}
	})
}

// The public lists: what is taken from them can be ranked.
func FuzzParseEPSSCSV(f *testing.F) {
	f.Add([]byte("#model_version:v2025.03.14,score_date:2026-12-01T00:00:00+0000\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9\n"))
	f.Add([]byte("cve,epss,percentile\nCVE-2024-0001,NaN,Inf\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := parseEPSSCSV(bytes.NewReader(b))
		if err != nil {
			return
		}
		for cve, s := range e.scores {
			if !(s.Score >= 0 && s.Score <= 1) || !(s.Percentile >= 0 && s.Percentile <= 1) {
				t.Fatalf("%q has the score %v, percentile %v", cve, s.Score, s.Percentile)
			}
		}
	})
}

func FuzzParseKEV(f *testing.F) {
	f.Add([]byte(`{"title":"t","catalogVersion":"2026.12.01","count":1,"vulnerabilities":[{"cveID":"CVE-2024-0001","dueDate":"2026-12-20"}]}`))
	f.Add([]byte(`{"vulnerabilities":null}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if k, err := ParseKEV(bytes.NewReader(b)); err == nil && k == nil {
			t.Fatal("no list and no error")
		}
	})
}

func FuzzParseMSRC(f *testing.F) {
	f.Add([]byte(`{"DocumentTitle":{"Value":"December 2026"},"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows 11"}]},"Vulnerability":[{"CVE":"CVE-2026-1","Remediations":[{"FixedBuild":"10.0.1.2","ProductID":["1"]}]}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if d, err := ParseMSRC(bytes.NewReader(b)); err == nil && d == nil {
			t.Fatal("no document and no error")
		}
	})
}

func FuzzParseIndexes(f *testing.F) {
	f.Add([]byte("cve,exploitation,automatable,impact\nCVE-2024-0001,active,yes,total\n"))
	f.Add([]byte(`{"catalog":5}` + "\n" + `{"cve":"CVE-2024-0001","product":"git","ranges":[{"lt":"2.45.1"}]}` + "\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseSSVCIndex(bytes.NewReader(b))
		p, err := ParseProductIndex(bytes.NewReader(b))
		if err != nil {
			return
		}
		for id, list := range p.by {
			if _, ok := ProductByID(id); !ok {
				t.Fatalf("a program that is not in the catalog: %q", id)
			}
			for _, c := range list {
				if len(c.Ranges) == 0 || !ssvcNameRe.MatchString(c.CVE) {
					t.Fatalf("taken: %+v", c)
				}
			}
		}
	})
}
