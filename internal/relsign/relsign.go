// Package relsign says whether a release of whitehat is one its owner made.
//
// A release publishes the SHA-256 of its files (SHA256SUMS.txt). That list and
// the files come from the same place, so whoever can change the one can change
// the other. The owner therefore signs the list with a key that is on no
// server (cmd/whitehat-sign), and the public half of the key is compiled into
// whitehat: a program that repairs or updates itself with administrator rights
// takes nothing that this key did not sign.
//
// The signature covers the version as well as the list. An older release,
// rightly signed, cannot be passed off as a newer one.
//
// What it does not show: that the owner's own computer built the files from
// the published source. The daily check on GitHub rebuilds them and compares
// (.github/workflows/daily.yml).
package relsign

import (
	"crypto/ed25519"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
)

// Name is the signature's file name, published beside the list.
const Name = "SHA256SUMS.txt.sig"

// MaxBytes bounds a signature file: it is one short line.
const MaxBytes = 1024

// ImagePrefix is the name under which the list carries the digest of the
// release's container image: "<64 hex>  whitehat-image-<version>".
const ImagePrefix = "whitehat-image-"

//go:embed keys
var keyFiles embed.FS

// Key is the public half of a key that may sign releases.
type Key struct {
	Name string
	Pub  ed25519.PublicKey
}

var (
	versionRe = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}$`)
	nameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)
)

// ErrNotSigned means that no key of this program signed the list.
var ErrNotSigned = errors.New("it is not signed with a release key this whitehat knows")

// ValidName reports whether s can name a key.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// Keys are the keys compiled into this program, by name. A file that is not a
// key is left out; the tests and build.ps1 refuse such a file.
func Keys() []Key {
	files, _ := fs.Glob(keyFiles, "keys/*.pub")
	sort.Strings(files)
	var out []Key
	for _, f := range files {
		b, err := keyFiles.ReadFile(f)
		if err != nil {
			continue
		}
		if k, err := ParseKey(string(b)); err == nil {
			out = append(out, k)
		}
	}
	return out
}

// FormatKey is the text of a public key file.
func FormatKey(k Key) string {
	return "whitehat-release-key v1 " + k.Name + " " + base64.StdEncoding.EncodeToString(k.Pub) + "\n"
}

// ParseKey reads it.
func ParseKey(text string) (Key, error) {
	f := strings.Split(strings.TrimRight(text, "\r\n"), " ")
	if len(f) != 4 || f[0] != "whitehat-release-key" || f[1] != "v1" || !nameRe.MatchString(f[2]) {
		return Key{}, errors.New("this is not a whitehat release key")
	}
	pub, err := base64.StdEncoding.Strict().DecodeString(f[3])
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return Key{}, errors.New("this is not a whitehat release key")
	}
	return Key{Name: f[2], Pub: pub}, nil
}

// message is what is signed. The first line keeps a signature made for
// anything else from counting here.
func message(version string, sums []byte) []byte {
	h := sha256.Sum256(sums)
	return []byte("whitehat release list v1\n" + version + "\n" + hex.EncodeToString(h[:]) + "\n")
}

// Sign makes the text of the signature file.
func Sign(priv ed25519.PrivateKey, version string, sums []byte) (string, error) {
	if !versionRe.MatchString(version) {
		return "", fmt.Errorf("%q is not the version of a release", version)
	}
	return "whitehat-release-sig v1 " + version + " " + base64.StdEncoding.EncodeToString(ed25519.Sign(priv, message(version, sums))) + "\n", nil
}

// Verify says which of keys signed the list as that of the release version.
func Verify(keys []Key, version string, sums, sig []byte) (string, error) {
	if len(keys) == 0 {
		return "", errors.New("this whitehat carries no release key to check it with")
	}
	if !versionRe.MatchString(version) || len(sig) > MaxBytes {
		return "", ErrNotSigned
	}
	f := strings.Split(strings.TrimRight(string(sig), "\r\n"), " ")
	if len(f) != 4 || f[0] != "whitehat-release-sig" || f[1] != "v1" {
		return "", ErrNotSigned
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(f[3])
	if err != nil || len(raw) != ed25519.SignatureSize {
		return "", ErrNotSigned
	}
	if f[2] != version {
		if versionRe.MatchString(f[2]) {
			return "", fmt.Errorf("its signature is for release %s, not %s", f[2], version)
		}
		return "", ErrNotSigned
	}
	for _, k := range keys {
		if len(k.Pub) == ed25519.PublicKeySize && ed25519.Verify(k.Pub, message(version, sums), raw) {
			return k.Name, nil
		}
	}
	return "", ErrNotSigned
}
