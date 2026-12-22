// Package selfcheck compares whitehat's own program files with the release
// they claim to be.
//
// Each release publishes the SHA-256 of its files (SHA256SUMS.txt). The check
// hashes the program that is running, and the setup program kept beside it,
// and compares them with that list; on an installed copy it also checks that
// only administrators can change the program folder. One GET fetches the
// list; nothing about this computer is sent.
//
// The list must be signed with the owner's release key (internal/relsign): the
// list and the files come from the same place, so without that whoever can
// change the one could change the other.
//
// What it shows: the files are the ones the owner released, so they were not
// damaged or swapped after the install. What it cannot show: that a program
// with administrator rights has not changed this check too.
// A second computer comparing this one's hash is the stronger witness.
package selfcheck

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// Base is where releases are published.
const Base = "https://github.com/DV1-321/whitehat/releases/download/"

var (
	releaseRe = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}$`)
	sumLineRe = regexp.MustCompile(`^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]{0,120})$`)
)

// Released reports whether version names a release (not a build of one's own).
func Released(version string) bool { return releaseRe.MatchString(version) }

// SumsURL is the address of a release's list of hashes.
func SumsURL(version string) string { return Base + "v" + version + "/SHA256SUMS.txt" }

// SigURL is the address of the signature of that list.
func SigURL(version string) string { return SumsURL(version) + ".sig" }

// SetupName is the setup program of a release for Windows, as published.
func SetupName(version string) string { return "whitehat-setup-" + version + "-windows-amd64.exe" }

// ExeName is the program of a release for one platform, as the list names it.
func ExeName(goos, goarch string) string {
	n := "whitehat-" + goos + "-" + goarch
	if goos == "windows" {
		n += ".exe"
	}
	return n
}

// ZipName is the package of a release for one platform, as published.
func ZipName(version, goos, goarch string) string {
	return "whitehat-" + version + "-" + goos + "-" + goarch + ".zip"
}

// Unpack takes the whitehat program out of the package of a release for Linux
// or macOS, at most most bytes of it. It reads that one file and no other, and
// writes nothing.
func Unpack(pkg []byte, version, goos, goarch string, most int64) ([]byte, error) {
	r, err := zip.NewReader(bytes.NewReader(pkg), int64(len(pkg)))
	if err != nil {
		return nil, fmt.Errorf("the package of the release cannot be read: %v", err)
	}
	name := strings.TrimSuffix(ZipName(version, goos, goarch), ".zip") + "/whitehat"
	for _, f := range r.File {
		if strings.ReplaceAll(f.Name, `\`, "/") != name {
			continue
		}
		in, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer in.Close()
		b, err := io.ReadAll(io.LimitReader(in, most+1))
		if err == nil && int64(len(b)) > most {
			err = errors.New("the program in the package is larger than it should be")
		}
		return b, err
	}
	return nil, errors.New("the package of the release holds no " + name)
}

// ParseSums reads a list of hashes: lines of 64 hex characters, two spaces
// and a file name. Any other line is left out.
func ParseSums(b []byte) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if m := sumLineRe.FindStringSubmatch(strings.TrimRight(l, "\r")); m != nil {
			out[m[2]] = m[1]
		}
	}
	return out
}

// ErrNotThere means that the release publishes no file of that name.
var ErrNotThere = errors.New("the release publishes no such file")

// Fetch gets one published file over HTTPS, at most limit bytes of it.
func Fetch(ctx context.Context, url, agent string, limit int64) ([]byte, error) {
	if !strings.HasPrefix(url, Base) {
		return nil, errors.New("not an address of a whitehat release")
	}
	client := &http.Client{
		Timeout:   5 * time.Minute,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || req.URL.Scheme != "https" {
				return errors.New("the download was sent somewhere whitehat does not follow")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", agent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrNotThere
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the release page answered HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("the file is larger than a release file should be")
	}
	return b, nil
}

// Sum is the SHA-256 of a file, as hex.
func Sum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// File is one program file and how it compares.
type File struct {
	Name  string `json:"name"` // what it is, for people
	Path  string `json:"path"`
	Got   string `json:"sha256,omitempty"`
	Want  string `json:"published,omitempty"`
	State string `json:"state"` // match, differs, unlisted, unreadable
}

// Result is one check.
type Result struct {
	At      time.Time `json:"at"`
	Version string    `json:"version"`
	Files   []File    `json:"files,omitempty"`
	// Skipped says why nothing was compared: not a release, or the list could
	// not be fetched.
	Skipped string `json:"skipped,omitempty"`
	// Unsigned says why the release's list of hashes is not the owner's word,
	// or "". Nothing is compared with such a list, and nothing is installed
	// from that release.
	Unsigned string `json:"unsigned,omitempty"`
	// Folder says why someone other than an administrator could change the
	// program folder of an installed copy, or "".
	Folder string `json:"folder,omitempty"`
}

// Differs reports whether a file is not the published one.
func (r Result) Differs() bool {
	for _, f := range r.Files {
		if f.State == "differs" {
			return true
		}
	}
	return false
}

// Bad reports whether the check found something wrong.
func (r Result) Bad() bool { return r.Differs() || r.Folder != "" || r.Unsigned != "" }

// repairHow and installer name the command and the installer of this system.
func repairHow() string {
	if runtime.GOOS == "windows" {
		return "whitehat selfcheck -repair (from a window opened as administrator)"
	}
	return "sudo /opt/whitehat/whitehat selfcheck -repair"
}

func installer() string {
	if runtime.GOOS == "windows" {
		return "its setup program"
	}
	return "\"sudo ./whitehat install\" of a release you downloaded"
}

// Text says how the check went, for a person.
func (r Result) Text() string {
	var b strings.Builder
	if r.Skipped != "" {
		b.WriteString("whitehat's own files were not compared: " + r.Skipped + ".\n")
	}
	if r.Unsigned != "" {
		b.WriteString("NOT SIGNED  the list of hashes of release " + r.Version + " cannot be trusted: " + r.Unsigned + ". Nothing was compared with it, and whitehat installs nothing from that release.\n")
	}
	for _, f := range r.Files {
		switch f.State {
		case "match":
			fmt.Fprintf(&b, "ok       %s is the published file of release %s.\n", f.Name, r.Version)
		case "differs":
			fmt.Fprintf(&b, "DIFFERS  %s (%s) is not the published file of release %s.\n         here:      %s\n         published: %s\n", f.Name, f.Path, r.Version, f.Got, f.Want)
		case "unlisted":
			fmt.Fprintf(&b, "unknown  %s: release %s does not publish a hash for it, so it could not be compared.\n", f.Name, r.Version)
		default:
			fmt.Fprintf(&b, "unknown  %s (%s) could not be read.\n", f.Name, f.Path)
		}
	}
	if r.Folder != "" {
		b.WriteString("CHANGEABLE  the program folder: " + r.Folder + ".\n")
	}
	switch {
	case r.Differs():
		b.WriteString("A file that differs was damaged or replaced after the install. To put the published files back: " + repairHow() + ", or \"Self-repair\" on the page.\n")
	case r.Folder != "":
		b.WriteString("Install whitehat again with " + installer() + ", which makes the folder one only administrators can change.\n")
	case r.Unsigned != "":
		b.WriteString("Either the release was published without its signature, or somebody changed what is published. Do not install from the release page until you know which.\n")
	case r.Skipped == "":
		all := len(r.Files) > 0
		for _, f := range r.Files {
			all = all && f.State == "match"
		}
		if all {
			b.WriteString("whitehat's own files are the published ones.\n")
		} else {
			b.WriteString("Nothing differs, but not every file could be compared.\n")
		}
	}
	return b.String()
}

// Options for Check.
type Options struct {
	Exe     string // the program that is running
	Version string
	GOOS    string
	GOARCH  string
	Sums    map[string]string // the release's list; nil with SumsErr
	SumsErr error
	// Unsigned: the list was fetched, and its signature does not hold.
	Unsigned string
	// Folder says why a path could be changed without administrator rights,
	// or "". nil: not checked.
	Folder func(path string) string
	// Installed says whether Exe is an installed copy (in a folder that
	// should be administrators-only).
	Installed bool
	Now       time.Time
}

// Check compares the files.
func Check(opt Options) Result {
	r := Result{At: opt.Now.UTC(), Version: opt.Version}
	if opt.Installed && opt.Folder != nil {
		r.Folder = opt.Folder(opt.Exe)
	}
	switch {
	case !Released(opt.Version):
		r.Skipped = "this is a build of your own (" + opt.Version + "), not a release"
		return r
	case opt.SumsErr != nil:
		r.Skipped = "the list of hashes of release " + opt.Version + " could not be fetched (" + opt.SumsErr.Error() + ")"
		return r
	}
	if opt.Unsigned != "" {
		r.Unsigned = opt.Unsigned
		return r
	}
	one := func(name, path, listed string) {
		f := File{Name: name, Path: path, Want: opt.Sums[listed]}
		got, err := Sum(path)
		switch {
		case err != nil:
			f.State = "unreadable"
		case f.Want == "":
			f.Got, f.State = got, "unlisted"
		case got == f.Want:
			f.Got, f.State = got, "match"
		default:
			f.Got, f.State = got, "differs"
		}
		r.Files = append(r.Files, f)
	}
	one("the whitehat program", opt.Exe, ExeName(opt.GOOS, opt.GOARCH))
	if opt.GOOS == "windows" && opt.Installed {
		setup := filepath.Join(filepath.Dir(opt.Exe), "whitehat-setup.exe")
		if _, err := os.Lstat(setup); err == nil {
			one("the setup program kept beside it", setup, SetupName(opt.Version))
		}
	}
	return r
}
