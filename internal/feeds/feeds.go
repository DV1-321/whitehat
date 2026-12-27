// Package feeds keeps a local copy of public threat data. Every file is stored
// with a record of where it came from, when, its SHA-256 and its license, so a
// finding can cite exactly what it relied on. When a source is unreachable the
// last good copy stays in use and the report says how old it is.
//
// The agent downloads public data and matches it locally. It never sends the
// host inventory to an outside service.
package feeds

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"whitehat/internal/safefile"
	"whitehat/internal/wording"
)

// Meta records the provenance of one stored file.
type Meta struct {
	Source    string    `json:"source"`
	URL       string    `json:"url"`
	FinalURL  string    `json:"final_url,omitempty"`
	FetchedAt time.Time `json:"fetched_at"`
	CheckedAt time.Time `json:"checked_at"`
	// ChangedAt is when a download last brought different content. Records
	// written before this was noted have none.
	ChangedAt    *time.Time        `json:"changed_at,omitempty"`
	ETag         string            `json:"etag,omitempty"`
	LastModified string            `json:"last_modified,omitempty"`
	SHA256       string            `json:"sha256"`
	Bytes        int64             `json:"bytes"`
	License      string            `json:"license"`
	LicenseURL   string            `json:"license_url"`
	Terms        string            `json:"terms"`
	LastError    string            `json:"last_error,omitempty"`
	LastErrorAt  *time.Time        `json:"last_error_at,omitempty"`
	Extra        map[string]string `json:"extra,omitempty"`
}

// Asked is when the source was last asked with success: one that had nothing
// newer than the copy here is as current as one that was downloaded.
func (m Meta) Asked() time.Time {
	if m.CheckedAt.After(m.FetchedAt) {
		return m.CheckedAt
	}
	return m.FetchedAt
}

// Source describes where a feed comes from and how to accept it.
type Source struct {
	Key        string   // stable name, e.g. "kev", "osv/Debian", "msrc/2026-Nov"
	URLs       []string // first is primary; the rest are official fallbacks
	File       string   // path inside the store
	License    string
	LicenseURL string
	Terms      string
	MaxBytes   int64
	Accept     string
	Validate   func(path string) error
}

// Store is a folder of downloaded feeds.
type Store struct {
	Dir    string
	Client *http.Client
	Now    func() time.Time
}

// NewStore returns a store rooted at dir with a hardened HTTP client.
func NewStore(dir string) *Store {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: 90 * time.Second,
		DisableCompression:    true, // keep .gz files as served; hash what the server sent
	}
	return &Store{
		Dir: dir,
		Client: &http.Client{
			Transport: tr,
			Timeout:   30 * time.Minute,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Scheme != "https" {
					return fmt.Errorf("refusing redirect to non-HTTPS URL %s", req.URL)
				}
				if len(via) > 5 {
					return errors.New("too many redirects")
				}
				return nil
			},
		},
		Now: func() time.Time { return time.Now().UTC() },
	}
}

func (s *Store) path(rel string) string { return filepath.Join(s.Dir, filepath.FromSlash(rel)) }

// ReadMeta returns the provenance record for a stored file.
func (s *Store) ReadMeta(rel string) (Meta, bool) {
	b, err := os.ReadFile(s.path(rel) + ".meta.json")
	if err != nil {
		return Meta{}, false
	}
	var m Meta
	if json.Unmarshal(b, &m) != nil {
		return Meta{}, false
	}
	return m, true
}

func (s *Store) writeMeta(rel string, m Meta) error {
	b, _ := json.MarshalIndent(m, "", " ")
	p := s.path(rel) + ".meta.json"
	if err := safefile.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	return safefile.Write(p, append(b, '\n'), 0o640)
}

// download opens a new file beside dst for what is fetched, under a name of
// its own, so that two whitehats that fetch at the same moment do not write
// into each other's. What a run that was ended left there goes after a day.
func download(dst string, now time.Time) (string, *os.File, error) {
	left, _ := filepath.Glob(dst + ".*.download")
	for _, p := range append(left, dst+".download") { // the second: before 0.3.65
		if st, err := os.Lstat(p); err == nil && now.Sub(st.ModTime()) > 24*time.Hour {
			os.Remove(p)
		}
	}
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", nil, err
	}
	tmp := dst + "." + hex.EncodeToString(b[:]) + ".download"
	f, err := safefile.Create(tmp, 0o640)
	return tmp, f, err
}

// Fetch downloads a source if it changed. A failed download never replaces a
// good copy: the new file is validated before it is moved into place.
func (s *Store) Fetch(ctx context.Context, src Source, userAgent string) (changed bool, err error) {
	dst := s.path(src.File)
	if err := safefile.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return false, err
	}
	meta, hadMeta := s.ReadMeta(src.File)
	_, statErr := os.Stat(dst)
	have := statErr == nil && hadMeta && meta.SHA256 != ""
	var errs []string
	for _, url := range src.URLs {
		changed, err := s.fetchOne(ctx, src, url, userAgent, &meta, have && meta.URL == url)
		if err == nil {
			return changed, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", url, err))
	}
	meta.Source = src.Key
	meta.LastError = strings.Join(errs, "; ")
	t := s.Now()
	meta.LastErrorAt = &t
	if meta.License == "" {
		meta.License, meta.LicenseURL, meta.Terms = src.License, src.LicenseURL, src.Terms
	}
	_ = s.writeMeta(src.File, meta)
	return false, errors.New(meta.LastError)
}

func (s *Store) fetchOne(ctx context.Context, src Source, url, ua string, meta *Meta, conditional bool) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept-Encoding", "identity")
	if src.Accept != "" {
		req.Header.Set("Accept", src.Accept)
	}
	if conditional {
		if meta.ETag != "" {
			req.Header.Set("If-None-Match", meta.ETag)
		}
		if meta.LastModified != "" {
			req.Header.Set("If-Modified-Since", meta.LastModified)
		}
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	now := s.Now()
	if resp.StatusCode == http.StatusNotModified && conditional {
		meta.CheckedAt = now
		meta.LastError = ""
		return false, s.writeMeta(src.File, *meta)
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	dst := s.path(src.File)
	tmp, f, err := download(dst, now)
	if err != nil {
		return false, err
	}
	h := sha256.New()
	limit := src.MaxBytes
	if limit <= 0 {
		limit = 512 << 20
	}
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return false, err
	}
	if n > limit {
		os.Remove(tmp)
		return false, fmt.Errorf("larger than the %d MB limit", limit>>20)
	}
	if src.Validate != nil {
		if err := src.Validate(tmp); err != nil {
			os.Remove(tmp)
			return false, fmt.Errorf("downloaded file failed validation: %w", err)
		}
	}
	sum := hex.EncodeToString(h.Sum(nil))
	changed := sum != meta.SHA256
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp) // up to a gigabyte, left behind when the old file is in use
		return false, err
	}
	extra, changedAt := meta.Extra, meta.ChangedAt
	if changed {
		changedAt = &now
	}
	*meta = Meta{
		Source: src.Key, URL: url, FinalURL: resp.Request.URL.String(),
		FetchedAt: now, CheckedAt: now, ChangedAt: changedAt,
		ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified"),
		SHA256: sum, Bytes: n,
		License: src.License, LicenseURL: src.LicenseURL, Terms: src.Terms,
		Extra: extra,
	}
	return changed, s.writeMeta(src.File, *meta)
}

// UpdateOptions choose what to download.
type UpdateOptions struct {
	Sources       []string // kev, epss, osv, usn, msrc, ssvc, feodo, drop, drop6, release
	OSVEcosystems []string // Debian, Go
	MSRCMonths    int
	Log           io.Writer
	UserAgent     string
}

// Update refreshes the chosen sources. It keeps going when one source fails
// and returns an error only if a source has neither a fresh nor an old copy.
func (s *Store) Update(ctx context.Context, opt UpdateOptions) error {
	if opt.Log == nil {
		opt.Log = io.Discard
	}
	if opt.UserAgent == "" {
		opt.UserAgent = "whitehat"
	}
	if err := safefile.MkdirAll(s.Dir, 0o750); err != nil {
		return err
	}
	var missing []string
	// fetch reports whether there is a copy now, a new one or the one before.
	fetch := func(src Source) bool {
		fmt.Fprintf(opt.Log, "  %-22s ", src.Key)
		changed, err := s.Fetch(ctx, src, opt.UserAgent)
		switch {
		case err != nil:
			if _, statErr := os.Stat(s.path(src.File)); statErr == nil {
				fmt.Fprintf(opt.Log, "FAILED, keeping the previous copy: %v\n", short(err))
			} else {
				fmt.Fprintf(opt.Log, "FAILED, no copy available: %v\n", short(err))
				return false
			}
		case changed:
			m, _ := s.ReadMeta(src.File)
			fmt.Fprintf(opt.Log, "updated (%s, sha256 %s)\n", humanBytes(m.Bytes), m.SHA256[:12])
		default:
			fmt.Fprintf(opt.Log, "unchanged\n")
		}
		return true
	}
	run := func(src Source) {
		if !fetch(src) {
			missing = append(missing, src.Key)
		}
	}
	for _, name := range opt.Sources {
		switch name {
		case "kev":
			run(KEVSource())
		case "epss":
			run(EPSSSource())
		case "osv":
			for _, eco := range opt.OSVEcosystems {
				if eco == "Ubuntu" { // asked for by name before 0.3.81
					fmt.Fprintf(opt.Log, "  %-22s not needed any more: Ubuntu's own notices (usn) are downloaded by themselves\n", "osv/Ubuntu")
					continue
				}
				src, err := OSVSource(eco)
				if err != nil {
					fmt.Fprintf(opt.Log, "  %-22s %v\n", "osv/"+eco, err)
					missing = append(missing, "osv/"+eco)
					continue
				}
				run(src)
			}
		case "usn":
			// A release Canonical stops publishing is no failure of the rest.
			have := 0
			for _, u := range ubuntuReleases {
				if fetch(USNSource(u.name)) {
					have++
				}
			}
			if have == 0 {
				missing = append(missing, "usn (Ubuntu's notices)")
				continue
			}
			s.dropOSVUbuntu(opt.Log)
		case "ssvc":
			// Validation reads the whole archive; keep what it read, so the
			// index is not made from a second pass.
			var read *archive
			src := SSVCSource()
			src.Validate = func(p string) error {
				x, err := readArchive(p)
				if err == nil {
					read = x
				}
				return err
			}
			run(src)
			if err := s.syncSSVCIndex(read); err != nil {
				fmt.Fprintf(opt.Log, "  %-22s the index could not be made: %v\n", "ssvc", short(err))
			}
		case "msrc":
			if err := s.updateMSRC(ctx, opt, run); err != nil && len(s.msrcDocs()) == 0 {
				missing = append(missing, "msrc (monthly documents)")
			}
		case "feodo":
			run(FeodoSource())
		case "drop":
			run(DROPSource())
		case "drop6":
			run(DROP6Source())
		case "release":
			// whitehat's own release list. Not threat data: when it cannot be
			// fetched nothing is missing, so it never fails an update.
			fmt.Fprintf(opt.Log, "  %-22s ", "release")
			if _, err := s.Fetch(ctx, ReleaseSource(), opt.UserAgent); err != nil {
				fmt.Fprintf(opt.Log, "not checked: %v\n", short(err))
			} else {
				fmt.Fprintf(opt.Log, "checked\n")
			}
		default:
			return fmt.Errorf("unknown source %q (use kev, epss, osv, usn, msrc, ssvc, feodo, drop, drop6, release)", name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("no usable copy of: %s", strings.Join(missing, ", "))
	}
	return nil
}

// dropOSVUbuntu removes the archive of Ubuntu advisories that older versions
// downloaded when asked to, close to 1 GB: nothing reads it since Ubuntu's own
// notices are here.
func (s *Store) dropOSVUbuntu(log io.Writer) {
	const old = "osv/Ubuntu-all.zip"
	if st, err := os.Lstat(s.path(old)); err == nil && st.Mode().IsRegular() && os.Remove(s.path(old)) == nil {
		fmt.Fprintf(log, "  %-22s removed (%s): Ubuntu's own notices replace it\n", "osv/Ubuntu", humanBytes(st.Size()))
	}
	if !fileThere(s.path(old)) {
		os.Remove(s.path(old) + ".meta.json")
	}
}

// newsUnasked is how long a source that cannot be asked "did you change" is
// left alone between two checks for news: asking it means downloading it.
const newsUnasked = time.Hour

// News asks the two sources that say a weakness is being used in attacks,
// CISA's list and Microsoft's releases, whether they changed, and downloads
// what did. It is made to run every few minutes: CISA's list is asked with a
// conditional request, which is answered without the file when nothing
// changed. Microsoft's list of releases cannot be asked that way, so it is
// fetched at most once an hour, and a monthly document only when that list
// says it was revised. It returns the sources that brought new content; a
// source that could not be reached keeps its copy, and the error says so.
func (s *Store) News(ctx context.Context, opt UpdateOptions) (changed []string, err error) {
	if opt.Log == nil {
		opt.Log = io.Discard
	}
	if opt.UserAgent == "" {
		opt.UserAgent = "whitehat"
	}
	if err := safefile.MkdirAll(s.Dir, 0o750); err != nil {
		return nil, err
	}
	var errs []string
	run := func(src Source) {
		ch, err := s.Fetch(ctx, src, opt.UserAgent)
		if err != nil {
			errs = append(errs, src.Key+": "+short(err))
		} else if ch {
			changed = append(changed, src.Key)
		}
	}
	// due says whether a source may be asked now.
	due := func(src Source) bool {
		m, ok := s.ReadMeta(src.File)
		if !ok || m.ETag != "" || m.LastModified != "" {
			return true
		}
		last := m.CheckedAt
		if m.LastErrorAt != nil && m.LastErrorAt.After(last) {
			last = *m.LastErrorAt
		}
		return s.Now().Sub(last) >= newsUnasked
	}
	if src := KEVSource(); due(src) {
		run(src)
	}
	if due(MSRCUpdatesSource()) {
		if err := s.updateMSRC(ctx, opt, run); err != nil && len(errs) == 0 {
			errs = append(errs, "msrc: "+short(err))
		}
	}
	if len(errs) > 0 {
		err = errors.New(strings.Join(errs, "; "))
	}
	return changed, err
}

// Changed is when any stored source last brought different content, or the
// zero time when none has since that began to be noted.
func (s *Store) Changed() time.Time {
	var at time.Time
	metas, _ := s.AllMeta()
	for _, m := range metas {
		if m.Source != "release" && m.ChangedAt != nil && m.ChangedAt.After(at) {
			at = *m.ChangedAt
		}
	}
	return at
}

// PrintStatus lists stored feeds with age, hash and license.
func (s *Store) PrintStatus(w io.Writer) error {
	metas, err := s.AllMeta()
	if err != nil {
		return err
	}
	if len(metas) == 0 {
		fmt.Fprintf(w, "no feeds in %s yet; run: whitehat feeds update\n", s.Dir)
		return nil
	}
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SOURCE\tFETCHED\tAGE\tSIZE\tSHA256\tLICENSE\tLAST ERROR")
	now := s.Now()
	for _, m := range metas {
		age, fetched := "-", "never"
		if !m.FetchedAt.IsZero() {
			age = now.Sub(m.FetchedAt).Round(time.Minute).String()
			fetched = m.FetchedAt.Format("2006-01-02 15:04")
		}
		sum := m.SHA256
		if len(sum) > 12 {
			sum = sum[:12]
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", m.Source, fetched, age,
			humanBytes(m.Bytes), sum, m.License, short(errors.New(m.LastError)))
	}
	return tw.Flush()
}

// AllMeta returns every provenance record in the store, sorted by source.
func (s *Store) AllMeta() ([]Meta, error) {
	var out []Meta
	err := filepath.WalkDir(s.Dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return filepath.SkipAll
			}
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".meta.json") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		var m Meta
		if json.Unmarshal(b, &m) == nil {
			out = append(out, m)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out, err
}

func short(err error) string {
	if err == nil || err.Error() == "" {
		return ""
	}
	s := err.Error()
	if len(s) > 140 {
		s = wording.Cut(s, 140)
	}
	return s
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
