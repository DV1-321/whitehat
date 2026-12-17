package feeds

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The "release" source: the list of whitehat's own published releases, so the
// overview can say that a newer version exists. It is fetched with the threat
// data and like it: one GET, nothing about this computer is sent, and what
// comes back is only read: this package takes version numbers from it and
// nothing else. What may be installed is decided by the signature of the
// release's owner (internal/relsign, cmd/whitehat/update.go).

// ReleasesPage is where a person reads about and downloads releases.
const ReleasesPage = "https://github.com/DV1-321/whitehat/releases"

const (
	releaseAPI  = "https://api.github.com/repos/DV1-321/whitehat/releases?per_page=20"
	releaseFile = "whitehat/releases.json"
)

// ReleaseSource is the list of published releases.
func ReleaseSource() Source {
	return Source{
		Key: "release", URLs: []string{releaseAPI}, File: releaseFile,
		License: "n/a", LicenseURL: ReleasesPage, Terms: "whitehat's own release list; only version numbers are read",
		MaxBytes: 4 << 20, Accept: "application/vnd.github+json",
		Validate: func(path string) error {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var list []json.RawMessage
			return json.Unmarshal(b, &list)
		},
	}
}

// ReleasesAt is when the list of releases was last fetched; zero: never.
func (s *Store) ReleasesAt() time.Time {
	m, _ := s.ReadMeta(releaseFile)
	return m.CheckedAt
}

var releaseTagRe = regexp.MustCompile(`^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})$`)

// versionOf reads "0.3.13", "v0.3.13" or "0.3.13-dev" as three numbers.
func versionOf(s string) ([3]int, bool) {
	if i := strings.IndexByte(s, '-'); i >= 0 {
		s = s[:i]
	}
	m := releaseTagRe.FindStringSubmatch(s)
	if m == nil {
		return [3]int{}, false
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, true
}

func newer(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

// NewerRelease returns the newest published version above running, as
// "0.3.14", and the address of its page. The list is untrusted: only tags of
// the form v1.2.3 count, drafts are left out, and the address is built here
// from the numbers, never taken from the list.
func (s *Store) NewerRelease(running string) (version, url string, ok bool) {
	b, err := os.ReadFile(s.path(releaseFile))
	if err != nil {
		return "", "", false
	}
	return newerIn(b, running)
}

// newerIn is NewerRelease for the bytes of the list.
func newerIn(b []byte, running string) (version, url string, ok bool) {
	cur, known := versionOf(running)
	if !known {
		return "", "", false
	}
	var list []struct {
		Tag   string `json:"tag_name"`
		Draft bool   `json:"draft"`
		Pre   bool   `json:"prerelease"`
	}
	if json.Unmarshal(b, &list) != nil {
		return "", "", false
	}
	best := cur
	for _, r := range list {
		if v, good := versionOf(r.Tag); good && !r.Draft && !r.Pre && !strings.Contains(r.Tag, "-") && newer(v, best) {
			best = v
		}
	}
	if best == cur {
		return "", "", false
	}
	version = fmt.Sprintf("%d.%d.%d", best[0], best[1], best[2])
	return version, ReleasesPage + "/tag/v" + version, true
}
