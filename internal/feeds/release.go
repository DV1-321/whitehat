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
	releaseAPI = "https://api.github.com/repos/DV1-321/whitehat/releases?per_page=20"
	// releaseSums is the list of hashes of the newest release, asked for when
	// the API refuses: GitHub answers its API at most 60 times an hour for one
	// address without signing in, and computers that share an address (a
	// mobile network, an office, GitHub's own test machines) run out of that.
	// This file is not counted so. Its file names carry the version, and, as
	// in the API, the newest release is never a draft or a pre-release.
	releaseSums = ReleasesPage + "/latest/download/SHA256SUMS.txt"
	// releaseFile holds what came from either.
	releaseFile = "whitehat/releases.json"
)

// ReleaseSource is the list of published releases.
func ReleaseSource() Source {
	return Source{
		Key: "release", URLs: []string{releaseAPI, releaseSums}, File: releaseFile,
		License: "n/a", LicenseURL: ReleasesPage, Terms: "whitehat's own release list; only version numbers are read",
		MaxBytes: 4 << 20, Accept: "application/vnd.github+json",
		Validate: func(path string) error {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if _, ok := sumsVersion(b); ok {
				return nil
			}
			var list []json.RawMessage
			return json.Unmarshal(b, &list)
		},
	}
}

var (
	sumLineRe = regexp.MustCompile(`^[0-9a-f]{64} [ *](\S+)$`)
	sumNameRe = regexp.MustCompile(`^whitehat-(?:setup-|image-)?(\d{1,4}\.\d{1,4}\.\d{1,4})(?:-|$)`)
)

// sumsVersion is the version of a release by its list of hashes: the one its
// file names carry, when every line is a hash and a name and all the names
// that carry a version carry the same.
func sumsVersion(b []byte) (string, bool) {
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n"), "\n")
	if len(lines) > 100 {
		return "", false
	}
	var v string
	for _, line := range lines {
		m := sumLineRe.FindStringSubmatch(line)
		if m == nil {
			return "", false
		}
		n := sumNameRe.FindStringSubmatch(m[1])
		if n == nil {
			continue
		}
		if v != "" && n[1] != v {
			return "", false
		}
		v = n[1]
	}
	return v, v != ""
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

// releaseTags are the tags of the published releases in a list from the API,
// or the version of the one in a list of hashes; false: neither.
func releaseTags(b []byte) ([]string, bool) {
	if v, ok := sumsVersion(b); ok {
		return []string{v}, true
	}
	var list []struct {
		Tag   string `json:"tag_name"`
		Draft bool   `json:"draft"`
		Pre   bool   `json:"prerelease"`
	}
	if json.Unmarshal(b, &list) != nil {
		return nil, false
	}
	var tags []string
	for _, r := range list {
		if !r.Draft && !r.Pre {
			tags = append(tags, r.Tag)
		}
	}
	return tags, true
}

// newerIn is NewerRelease for the bytes of the list.
func newerIn(b []byte, running string) (version, url string, ok bool) {
	cur, known := versionOf(running)
	if !known {
		return "", "", false
	}
	tags, read := releaseTags(b)
	if !read {
		return "", "", false
	}
	best := cur
	for _, tag := range tags {
		if v, good := versionOf(tag); good && !strings.Contains(tag, "-") && newer(v, best) {
			best = v
		}
	}
	if best == cur {
		return "", "", false
	}
	version = fmt.Sprintf("%d.%d.%d", best[0], best[1], best[2])
	return version, ReleasesPage + "/tag/v" + version, true
}
