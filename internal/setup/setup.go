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
// overwritten on Windows but can be renamed, so an existing file is moved to
// dst+".old" first; the old copy is removed if nothing is using it.
func ReplaceFile(dst string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	old := dst + ".old"
	os.Remove(old)
	if _, err := os.Stat(dst); err == nil {
		if err := os.Rename(dst, old); err != nil {
			return fmt.Errorf("cannot replace %s: %w", dst, err)
		}
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	os.Remove(old) // fails while the old program is still running; harmless
	return nil
}
