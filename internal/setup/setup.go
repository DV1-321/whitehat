// Package setup holds the parts of the Windows setup program that do not need
// Windows: downloading osquery, checking it against a fixed SHA-256, taking
// osqueryi.exe out of the archive, and replacing an installed file.
package setup

import (
	"archive/zip"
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

// Download saves url to dst and fails unless its SHA-256 equals wantSHA.
// On any failure dst is removed.
func Download(ctx context.Context, client *http.Client, url, wantSHA, dst string) (err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: %s", url, resp.Status)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(dst)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		return err
	}
	if n > maxDownload {
		return errors.New("download is larger than expected; stopped")
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantSHA) {
		return fmt.Errorf("SHA-256 mismatch: got %s, expected %s", got, wantSHA)
	}
	return f.Close()
}

// ExtractOsqueryi writes the archive's osqueryi.exe to dst. Only that one
// entry is read; entry names are never used as paths.
func ExtractOsqueryi(zipPath, dst string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, e := range zr.File {
		name := strings.ReplaceAll(e.Name, `\`, "/")
		if !strings.EqualFold(path.Base(name), "osqueryi.exe") || e.FileInfo().IsDir() {
			continue
		}
		rc, err := e.Open()
		if err != nil {
			return err
		}
		defer rc.Close()
		data, err := io.ReadAll(io.LimitReader(rc, maxBinary+1))
		if err != nil {
			return err
		}
		if len(data) > maxBinary {
			return errors.New("osqueryi.exe in the archive is larger than expected")
		}
		return os.WriteFile(dst, data, 0o755)
	}
	return errors.New("osqueryi.exe not found in the archive")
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
