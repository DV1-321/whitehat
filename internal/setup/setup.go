// Package setup holds the parts of an install that do not need the system it
// is for: the Windows setup program and "whitehat install" on Linux and macOS
// both download osquery, check it against a fixed SHA-256, take the one
// program out of the archive, and put it in place. The download is kept in
// memory from the hash check to the install, so no staged copy can be swapped
// in between.
package setup

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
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
	"runtime"
	"strings"
	"time"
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

// osqueryUnix are osquery's own downloads for Linux and macOS, by system and
// processor, with their SHA-256 as downloaded from GitHub on 2026-12-17. The
// one for a Mac is a single program for both kinds of processor.
var osqueryUnix = map[string][2]string{
	"linux/amd64":  {"osquery-" + OsqueryVersion + "_1.linux_x86_64.tar.gz", "31435ee69c43449eba612d0f3df3f2bccfe59805ab9a14fadc550bdc34814f2e"},
	"linux/arm64":  {"osquery-" + OsqueryVersion + "_1.linux_aarch64.tar.gz", "121246c1c0f798dde5218d308f56e112d44f2b81fb28d215ebc5ed932a8c9bed"},
	"darwin/amd64": {"osqueryd-macos-bare-" + OsqueryVersion + ".tar.gz", "33b5ef57e24bb4af048ace9254562fdf125d396c77d3ccbfdca66ed99be1e903"},
	"darwin/arm64": {"osqueryd-macos-bare-" + OsqueryVersion + ".tar.gz", "33b5ef57e24bb4af048ace9254562fdf125d396c77d3ccbfdca66ed99be1e903"},
}

// OsqueryUnix is where osquery for Linux or macOS is downloaded from, and the
// SHA-256 it must have.
func OsqueryUnix(goos, goarch string) (url, sha string, err error) {
	f, ok := osqueryUnix[goos+"/"+goarch]
	if !ok {
		return "", "", fmt.Errorf("osquery publishes no program for %s on %s", goos, goarch)
	}
	return "https://github.com/osquery/osquery/releases/download/" + OsqueryVersion + "/" + f[0], f[1], nil
}

// OsquerydTo writes osqueryd out of such a download to w, without holding the
// whole program in memory: for Linux it is close to 300 MB. Only that one
// entry is read; entry names are never used as paths.
func OsquerydTo(w io.Writer, archive []byte) error {
	z, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	defer z.Close()
	for t := tar.NewReader(z); ; {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			return errors.New("osqueryd not found in the archive")
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || path.Base(h.Name) != "osqueryd" {
			continue
		}
		if h.Size > maxBinary {
			return errors.New("osqueryd in the archive is larger than expected")
		}
		_, err = io.Copy(w, t)
		return err
	}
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

// ReplaceFile puts data at dst. The new file is written beside it and flushed
// to the disk first, and only then changes places with the one that is there.
//
// A program that is running cannot be overwritten or deleted on Windows but
// can be renamed, so when dst cannot be replaced directly it is moved aside to
// dst+".old" and the new file takes its name. Windows has no way to do those
// two in one step while the program runs: if the power goes between them, about
// a millisecond, there is no file at dst, only the two beside it, and the next
// install puts that right. A copy from an earlier update that is still running there (a
// page or a Fix this window left open since then) cannot be deleted or
// replaced, so this one goes to dst+".old-2", ".old-3" and so on instead.
// Every older copy that nothing uses any more is removed.
func ReplaceFile(dst string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := writeThrough(tmp, data); err != nil {
		os.Remove(tmp)
		return err
	}
	defer os.Remove(tmp) // gone already when all went well
	if os.Rename(tmp, dst) == nil {
		RemoveOld(dst)
		return nil
	}
	if _, err := os.Lstat(dst); errors.Is(err, os.ErrNotExist) {
		// A first install, or one that follows a power cut between the two
		// steps: a copy moved aside may be the only one, so it stays until the
		// new file is there.
		if err := place(tmp, dst, data); err != nil {
			return fmt.Errorf("cannot write %s: %w", dst, err)
		}
		RemoveOld(dst)
		return nil
	}
	RemoveOld(dst)
	old := freeOld(dst)
	if old == "" {
		return fmt.Errorf("cannot replace %s: too many older copies of it are still running", dst)
	}
	if err := rename(dst, old); err != nil {
		return fmt.Errorf("cannot replace %s: %w", dst, err)
	}
	if err := place(tmp, dst, data); err != nil {
		// The one that was there goes back.
		if rerr := rename(old, dst); rerr != nil {
			return fmt.Errorf("cannot replace %s: %w; and the copy that was there could not be put back (%v): it is %s", dst, err, rerr, old)
		}
		return fmt.Errorf("cannot replace %s: %w", dst, err)
	}
	os.Remove(old) // fails while the old program is still running; harmless
	return nil
}

// place gives the new file tmp, which holds data, the name dst, which no file
// has. A program that has tmp open, as a virus scanner does with a file written
// a moment ago, can keep it from being renamed, and any account that may read
// the folder can do that on purpose. Nobody can have a file open that is not
// there yet, so the data is then written under that name at once.
func place(tmp, dst string, data []byte) error {
	if os.Rename(tmp, dst) == nil {
		return nil
	}
	err := writeThrough(dst, data)
	if err != nil {
		os.Remove(dst) // not half a program
	}
	return err
}

// writeThrough writes a file and waits until the disk has it.
func writeThrough(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// rename is os.Rename, tried again for about a second on Windows: a virus
// scanner often still has a file open that was written a moment ago.
func rename(from, to string) error {
	err := os.Rename(from, to)
	for wait := 20 * time.Millisecond; err != nil && runtime.GOOS == "windows" && wait <= 640*time.Millisecond; wait *= 2 {
		time.Sleep(wait)
		err = os.Rename(from, to)
	}
	return err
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
