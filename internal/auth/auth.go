// Package auth is the optional sign-in for the page "whitehat ui" serves.
//
// What it is for: the page already answers this computer only, and only a
// browser that was given the session's token. Sign-in adds a lock against
// someone else at the keyboard. It is not a lock on the environment folder:
// whoever can read and write those files can run whitehat without the page,
// and can delete the file this package keeps.
//
// Two ways to sign in, both checked on this computer and needing no network:
//   - a passkey: the browser's WebAuthn, so Windows Hello (PIN, fingerprint,
//     face), Touch ID or a USB security key. Only a public key is kept here;
//   - a passphrase, kept as a salted PBKDF2-HMAC-SHA256 hash, with a growing
//     wait after wrong tries.
//
// Only the standard library is used. The passkey check follows the WebAuthn
// rules for a sign-in without attestation: the browser hands over the public
// key at registration, and every later sign-in must be signed with it over
// this page's own address and a fresh random challenge.
package auth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// File is kept in the environment folder.
	File = "signin.json"

	iterations  = 600_000
	minPass     = 6
	maxPass     = 256
	maxPasskeys = 10
	freeTries   = 5
)

// Passkey is one registered authenticator. Nothing in it is secret.
type Passkey struct {
	ID    string    `json:"id"`  // the credential's id, base64url
	Key   string    `json:"key"` // its public key (SubjectPublicKeyInfo), base64
	Name  string    `json:"name"`
	Count uint32    `json:"count"`
	Added time.Time `json:"added"`
}

// State is what the file holds.
type State struct {
	// Skipped: the owner chose to use the page without signing in.
	Skipped  bool      `json:"skipped,omitempty"`
	Salt     string    `json:"salt,omitempty"`
	Hash     string    `json:"hash,omitempty"`
	Iter     int       `json:"iter,omitempty"`
	Passkeys []Passkey `json:"passkeys,omitempty"`
	// Fails counts wrong passphrases in a row; Until is when the next try is allowed.
	Fails int       `json:"fails,omitempty"`
	Until time.Time `json:"until,omitempty"`
}

// HasPassphrase reports whether a passphrase is set.
func (s *State) HasPassphrase() bool { return s.Hash != "" }

// Required reports whether the page asks for a sign-in.
func (s *State) Required() bool { return s.HasPassphrase() || len(s.Passkeys) > 0 }

// Decided reports whether the owner has chosen yet: a sign-in, or none.
func (s *State) Decided() bool { return s.Required() || s.Skipped }

var mu sync.Mutex

// Load reads the state. A missing file is the empty state. An unreadable one
// is an error, so that a damaged file never opens the page.
func Load(env string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(env, File))
	if errors.Is(err, os.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s cannot be read: %v. Remove it with: whitehat signin -reset", File, err)
	}
	return &s, nil
}

func save(env string, s *State) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(env, File+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(env, File))
}

func update(env string, f func(s *State) error) error {
	mu.Lock()
	defer mu.Unlock()
	s, err := Load(env)
	if err != nil {
		return err
	}
	if err := f(s); err != nil {
		return err
	}
	return save(env, s)
}

// Skip records that the owner uses the page without signing in. It removes
// any sign-in that was set.
func Skip(env string) error {
	return update(env, func(s *State) error {
		*s = State{Skipped: true}
		return nil
	})
}

// Reset removes the file: the page then asks the owner to choose again.
func Reset(env string) error {
	mu.Lock()
	defer mu.Unlock()
	err := os.Remove(filepath.Join(env, File))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// pbkdf2 is PBKDF2-HMAC-SHA256 (RFC 8018) for one 32-byte block.
func pbkdf2(pass, salt []byte, iter int) []byte {
	h := hmac.New(sha256.New, pass)
	h.Write(salt)
	h.Write([]byte{0, 0, 0, 1})
	u := h.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < iter; i++ {
		h.Reset()
		h.Write(u)
		u = h.Sum(u[:0])
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

// SetPassphrase sets or replaces the passphrase.
func SetPassphrase(env, pass string) error {
	if n := utf8.RuneCountInString(pass); n < minPass || len(pass) > maxPass {
		return fmt.Errorf("a passphrase needs at least %d characters", minPass)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	hash := pbkdf2([]byte(pass), salt, iterations)
	return update(env, func(s *State) error {
		s.Skipped = false
		s.Salt, s.Hash, s.Iter = base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(hash), iterations
		s.Fails, s.Until = 0, time.Time{}
		return nil
	})
}

// RemovePassphrase removes the passphrase. It refuses when no passkey would
// be left: switching sign-in off is Skip, a separate choice.
func RemovePassphrase(env string) error {
	return update(env, func(s *State) error {
		if len(s.Passkeys) == 0 {
			return errors.New("that is the only way to sign in; add a passkey first, or switch sign-in off")
		}
		s.Salt, s.Hash, s.Iter, s.Fails, s.Until = "", "", 0, 0, time.Time{}
		return nil
	})
}

// ErrWrong is a wrong passphrase or a passkey answer that did not verify.
var ErrWrong = errors.New("that did not match")

// LockedError says when the next passphrase try is allowed.
type LockedError struct{ Until time.Time }

func (e *LockedError) Error() string {
	return "too many wrong tries; try again after " + e.Until.UTC().Format("15:04:05 UTC")
}

// wait is how long the passphrase stays locked after n wrong tries in a row.
func wait(n int) time.Duration {
	if n < freeTries {
		return 0
	}
	d := 30 * time.Second << uint(min(n-freeTries, 7))
	return min(d, time.Hour)
}

// CheckPassphrase reports whether pass is the passphrase. Wrong tries are
// counted in the file, so restarting the page does not reset the wait.
func CheckPassphrase(env, pass string, now time.Time) error {
	mu.Lock()
	defer mu.Unlock()
	s, err := Load(env)
	if err != nil {
		return err
	}
	if !s.HasPassphrase() {
		return ErrWrong
	}
	if now.Before(s.Until) {
		return &LockedError{s.Until}
	}
	salt, err1 := base64.StdEncoding.DecodeString(s.Salt)
	want, err2 := base64.StdEncoding.DecodeString(s.Hash)
	if err1 != nil || err2 != nil || s.Iter < 1000 || s.Iter > 10_000_000 || len(pass) > maxPass {
		return ErrWrong
	}
	if subtle.ConstantTimeCompare(pbkdf2([]byte(pass), salt, s.Iter), want) == 1 {
		if s.Fails != 0 || !s.Until.IsZero() {
			s.Fails, s.Until = 0, time.Time{}
			return save(env, s)
		}
		return nil
	}
	s.Fails++
	s.Until = time.Time{}
	if d := wait(s.Fails); d > 0 {
		s.Until = now.Add(d)
	}
	if err := save(env, s); err != nil {
		return err
	}
	return ErrWrong
}

// NewChallenge returns 32 random bytes, base64url, for one passkey step.
func NewChallenge() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// RPID is the name passkeys are bound to: the host of the page's address.
// Browsers accept "localhost" there and no IP address.
func RPID(origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

const (
	flagPresent  = 0x01
	flagVerified = 0x04
	flagAttested = 0x40
)

// clientData checks what the browser says it signed for: the step, our
// challenge and our own address.
func clientData(raw []byte, typ, challenge, origin string) error {
	var c struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if len(raw) > 4096 || json.Unmarshal(raw, &c) != nil {
		return ErrWrong
	}
	if c.Type != typ || c.Origin != origin || c.CrossOrigin || challenge == "" ||
		subtle.ConstantTimeCompare([]byte(c.Challenge), []byte(challenge)) != 1 {
		return ErrWrong
	}
	return nil
}

// authData checks the authenticator's part: bound to our name, a person was
// there, and the authenticator checked who (PIN, fingerprint, face).
func authData(raw []byte, origin string) (flags byte, count uint32, err error) {
	if len(raw) < 37 || len(raw) > 4096 {
		return 0, 0, ErrWrong
	}
	want := sha256.Sum256([]byte(RPID(origin)))
	if !bytes.Equal(raw[:32], want[:]) {
		return 0, 0, ErrWrong
	}
	flags = raw[32]
	if flags&flagPresent == 0 || flags&flagVerified == 0 {
		return 0, 0, errors.New("the authenticator did not check who you are (PIN, fingerprint or face); whitehat needs that")
	}
	return flags, binary.BigEndian.Uint32(raw[33:37]), nil
}

// publicKey parses a SubjectPublicKeyInfo and keeps to the three kinds
// passkeys use.
func publicKey(spki []byte) (crypto.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, errors.New("that passkey's public key cannot be read")
	}
	switch p := k.(type) {
	case *ecdsa.PublicKey:
		if p.Curve == elliptic.P256() {
			return p, nil
		}
	case *rsa.PublicKey:
		if p.N.BitLen() >= 2048 {
			return p, nil
		}
	case ed25519.PublicKey:
		return p, nil
	}
	return nil, errors.New("that kind of passkey is not supported")
}

// Register adds a passkey. clientDataJSON and authenticatorData are what the
// browser returned for our challenge, id the credential's id and spki its
// public key.
func Register(env, origin, challenge, name string, clientDataJSON, authenticatorData, id, spki []byte, now time.Time) error {
	if err := clientData(clientDataJSON, "webauthn.create", challenge, origin); err != nil {
		return err
	}
	flags, count, err := authData(authenticatorData, origin)
	if err != nil {
		return err
	}
	// The attested part names the credential: 16 bytes, a length, the id.
	if flags&flagAttested == 0 || len(authenticatorData) < 55 {
		return ErrWrong
	}
	n := int(binary.BigEndian.Uint16(authenticatorData[53:55]))
	if n == 0 || n > 1023 || len(authenticatorData) < 55+n || !bytes.Equal(authenticatorData[55:55+n], id) {
		return ErrWrong
	}
	if _, err := publicKey(spki); err != nil {
		return err
	}
	name = strings.Join(strings.Fields(name), " ")
	if name == "" {
		name = "passkey"
	}
	if utf8.RuneCountInString(name) > 40 {
		name = string([]rune(name)[:40])
	}
	pk := Passkey{ID: base64.RawURLEncoding.EncodeToString(id), Key: base64.StdEncoding.EncodeToString(spki), Name: name, Count: count, Added: now.UTC().Truncate(time.Second)}
	return update(env, func(s *State) error {
		if len(s.Passkeys) >= maxPasskeys {
			return fmt.Errorf("at most %d passkeys; remove one first", maxPasskeys)
		}
		for _, p := range s.Passkeys {
			if p.ID == pk.ID {
				return errors.New("that passkey is already registered")
			}
		}
		s.Skipped = false
		s.Passkeys = append(s.Passkeys, pk)
		return nil
	})
}

// Verify checks a passkey sign-in: the answer must be signed, with a key
// registered here, over our address and our challenge.
func Verify(env, origin, challenge string, id, clientDataJSON, authenticatorData, sig []byte) error {
	if err := clientData(clientDataJSON, "webauthn.get", challenge, origin); err != nil {
		return err
	}
	_, count, err := authData(authenticatorData, origin)
	if err != nil {
		return err
	}
	want := base64.RawURLEncoding.EncodeToString(id)
	return update(env, func(s *State) error {
		var pk *Passkey
		for i := range s.Passkeys {
			if s.Passkeys[i].ID == want {
				pk = &s.Passkeys[i]
			}
		}
		if pk == nil {
			return ErrWrong
		}
		spki, err := base64.StdEncoding.DecodeString(pk.Key)
		if err != nil {
			return ErrWrong
		}
		key, err := publicKey(spki)
		if err != nil {
			return ErrWrong
		}
		cd := sha256.Sum256(clientDataJSON)
		signed := append(append([]byte(nil), authenticatorData...), cd[:]...)
		sum := sha256.Sum256(signed)
		ok := false
		switch k := key.(type) {
		case *ecdsa.PublicKey:
			ok = ecdsa.VerifyASN1(k, sum[:], sig)
		case *rsa.PublicKey:
			ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) == nil
		case ed25519.PublicKey:
			ok = ed25519.Verify(k, signed, sig)
		}
		if !ok {
			return ErrWrong
		}
		// A counter that does not move forward means the key was copied.
		if (count != 0 || pk.Count != 0) && count <= pk.Count {
			return errors.New("that passkey's counter went backwards, which a copied key does; it was refused. Remove it under Settings if it is yours")
		}
		pk.Count = count
		return nil
	})
}

// RemovePasskey removes the passkey at position i. It refuses when no way to
// sign in would be left.
func RemovePasskey(env string, i int) error {
	return update(env, func(s *State) error {
		if i < 0 || i >= len(s.Passkeys) {
			return errors.New("no such passkey")
		}
		if len(s.Passkeys) == 1 && !s.HasPassphrase() {
			return errors.New("that is the only way to sign in; set a passphrase first, or switch sign-in off")
		}
		s.Passkeys = append(s.Passkeys[:i], s.Passkeys[i+1:]...)
		return nil
	})
}
