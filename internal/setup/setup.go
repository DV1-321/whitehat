// Package setup holds the parts of the Windows setup program that do not need
// Windows: downloading osquery, checking it against a fixed SHA-256, taking
// osqueryi.exe out of the archive, and replacing an installed file. The
// download is kept in memory from the hash check to the install, so no
// staged copy can be swapped in between.
package setup

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	// OsqueryVersion and OsquerySHA256 match scripts/Install-Whitehat.ps1.
	// The hash is of osquery-5.24.1.windows_x86_64.zip as downloaded from
	// GitHub on 2026-11-30; cross-check it against https://osquery.io/downloads.
	OsqueryVersion = "5.24.1"
	OsquerySHA256  = "a71d6d3f57b9fb051988c341fd5186c548fcf83bc94f73cc2cc0a83d702391e9"

	maxDownload = 400 << 20 // the archive is about 100 MB
	maxBinary   = 400 << 20
)

// OsqueryURL is the only address the setup program downloads from.
func OsqueryURL() string {
	return "https://github.com/osquery/osquery/releases/download/" + OsqueryVersion +
		"/osquery-" + OsqueryVersion + ".windows_x86_64.zip"
}

// Fetch downloads url into memory and fails unless its SHA-256 equals
// wantSHA. The bytes that were hashed are the bytes returned: nothing is
// staged on disk, where another program running as the same person (but
// not elevated) could swap the file between the check and its use.
func Fetch(ctx context.Context, client *http.Client, url, wantSHA string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxDownload {
		return nil, errors.New("download is larger than expected; stopped")
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, wantSHA) {
		return nil, fmt.Errorf("SHA-256 mismatch: got %s, expected %s", got, wantSHA)
	}
	return data, nil
}

// OsqueryiFrom returns the archive's osqueryi.exe. Only that one entry is
// read; entry names are never used as paths.
func OsqueryiFrom(archive []byte) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	for _, e := range zr.File {
		name := strings.ReplaceAll(e.Name, `\`, "/")
		if !strings.EqualFold(path.Base(name), "osqueryi.exe") || e.FileInfo().IsDir() {
			continue
		}
		rc, err := e.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, maxBinary+1))
		rc.Close()
		if err != nil {
			return nil, err
		}
		if len(data) > maxBinary {
			return nil, errors.New("osqueryi.exe in the archive is larger than expected")
		}
		return data, nil
	}
	return nil, errors.New("osqueryi.exe not found in the archive")
}

// ReplaceFile puts data at dst. A program that is running cannot be
// overwritten or deleted on Windows but can be renamed, so an existing file
// is moved aside to dst+".old" first. A copy from an earlier update that is
// still running there (a page or a Fix this window left open since then)
// cannot be deleted or replaced, so this one goes to dst+".old-2", ".old-3"
// and so on instead. Every older copy that nothing uses any more is removed.
func ReplaceFile(dst string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	RemoveOld(dst)
	old := ""
	if _, err := os.Stat(dst); err == nil {
		if old = freeOld(dst); old == "" {
			return fmt.Errorf("cannot replace %s: too many older copies of it are still running", dst)
		}
		if err := os.Rename(dst, old); err != nil {
			return fmt.Errorf("cannot replace %s: %w", dst, err)
		}
	}
	// If the new file cannot be put in place, the one that was there goes back.
	restore := func() {
		if old != "" {
			os.Rename(old, dst)
		}
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		os.Remove(tmp)
		restore()
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		restore()
		return err
	}
	if old != "" {
		os.Remove(old) // fails while the old program is still running; harmless
	}
	return nil
}

// maxOld bounds the names tried for copies moved aside.
const maxOld = 50

// OldCopies lists the copies of dst that updates moved aside: dst+".old" and
// dst+".old-N".
func OldCopies(dst string) []string {
	dir, base := filepath.Split(dst)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	prefix := strings.ToLower(base) + ".old"
	var out []string
	for _, e := range entries {
		n := strings.ToLower(e.Name())
		if n == prefix || (strings.HasPrefix(n, prefix+"-") && allDigits(n[len(prefix)+1:])) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

// RemoveOld removes the older copies of dst that nothing uses any more and
// returns those still in use.
func RemoveOld(dst string) (inUse []string) {
	for _, p := range OldCopies(dst) {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			inUse = append(inUse, p)
		}
	}
	return inUse
}

// freeOld is the first of dst+".old", dst+".old-2", ... that does not exist.
func freeOld(dst string) string {
	for n := 1; n <= maxOld; n++ {
		p := dst + ".old"
		if n > 1 {
			p = fmt.Sprintf("%s.old-%d", dst, n)
		}
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			return p
		}
	}
	return ""
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
