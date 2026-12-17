package auth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPBKDF2(t *testing.T) {
	// RFC 7914 section 11, PBKDF2-HMAC-SHA-256, first 32 bytes.
	got := hex.EncodeToString(pbkdf2([]byte("passwd"), []byte("salt"), 1))
	if got != "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc" {
		t.Errorf("c=1: %s", got)
	}
	got = hex.EncodeToString(pbkdf2([]byte("Password"), []byte("NaCl"), 80000))
	if got != "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56" {
		t.Errorf("c=80000: %s", got)
	}
}

func TestPassphrase(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	if s, _ := Load(env); s.Decided() || s.Required() {
		t.Fatal("an empty folder has decided nothing")
	}
	if SetPassphrase(env, "short") == nil {
		t.Error("a short passphrase must be refused")
	}
	if err := SetPassphrase(env, "correct horse"); err != nil {
		t.Fatal(err)
	}
	if s, _ := Load(env); !s.Required() || s.Hash == "" || s.Iter != iterations {
		t.Fatalf("%+v", s)
	}
	if b, _ := os.ReadFile(filepath.Join(env, File)); string(b) == "" || json.Valid(b) == false || containsAny(string(b), "correct horse") {
		t.Error("the file must be JSON without the passphrase")
	}
	if err := CheckPassphrase(env, "correct horse", now); err != nil {
		t.Error(err)
	}
	for i := 0; i < freeTries; i++ {
		if err := CheckPassphrase(env, "wrong", now); !errors.Is(err, ErrWrong) {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	// Now locked: even the right one waits.
	var locked *LockedError
	if err := CheckPassphrase(env, "correct horse", now); !errors.As(err, &locked) {
		t.Fatalf("want locked, got %v", err)
	}
	if err := CheckPassphrase(env, "correct horse", now.Add(31*time.Second)); err != nil {
		t.Errorf("after the wait: %v", err)
	}
	if s, _ := Load(env); s.Fails != 0 {
		t.Error("a right passphrase clears the count")
	}
	if RemovePassphrase(env) == nil {
		t.Error("the only way to sign in must not be removable")
	}
	if err := Skip(env); err != nil {
		t.Fatal(err)
	}
	if s, _ := Load(env); s.Required() || !s.Decided() {
		t.Error("skip: decided, not required")
	}
	os.WriteFile(filepath.Join(env, File), []byte("{broken"), 0o600)
	if _, err := Load(env); err == nil {
		t.Error("a damaged file must not read as no sign-in")
	}
	for range 2 { // the second time there is nothing left to remove
		if Reset(env) != nil {
			t.Error("reset")
		}
	}
}

func containsAny(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

const origin = "http://localhost:4999"

func clientJSON(typ, challenge, org string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": org, "crossOrigin": false})
	return b
}

func authBytes(rp string, flags byte, count uint32, id []byte) []byte {
	h := sha256.Sum256([]byte(rp))
	b := append([]byte(nil), h[:]...)
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, count)
	if id != nil {
		b = append(b, make([]byte, 16)...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(id)))
		b = append(b, id...)
		b = append(b, 0xa0) // where the key in the authenticator's own form would follow
	}
	return b
}

func TestPasskey(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	id := []byte("credential-1")
	ch, _ := NewChallenge()
	uv := byte(flagPresent | flagVerified)

	reg := func(cd, ad []byte) error { return Register(env, origin, ch, " My  key ", cd, ad, id, spki, now) }
	good := authBytes("localhost", uv|flagAttested, 0, id)
	for name, err := range map[string]error{
		"wrong step":       reg(clientJSON("webauthn.get", ch, origin), good),
		"wrong challenge":  reg(clientJSON("webauthn.create", "other", origin), good),
		"wrong origin":     reg(clientJSON("webauthn.create", ch, "http://localhost:1"), good),
		"other site":       reg(clientJSON("webauthn.create", ch, origin), authBytes("evil.example", uv|flagAttested, 0, id)),
		"nobody checked":   reg(clientJSON("webauthn.create", ch, origin), authBytes("localhost", flagPresent|flagAttested, 0, id)),
		"other credential": reg(clientJSON("webauthn.create", ch, origin), authBytes("localhost", uv|flagAttested, 0, []byte("credential-2"))),
		"not attested":     reg(clientJSON("webauthn.create", ch, origin), authBytes("localhost", uv, 0, nil)),
	} {
		if err == nil {
			t.Errorf("%s: registered", name)
		}
	}
	if err := reg(clientJSON("webauthn.create", ch, origin), good); err != nil {
		t.Fatal(err)
	}
	if reg(clientJSON("webauthn.create", ch, origin), good) == nil {
		t.Error("the same passkey twice")
	}
	s, _ := Load(env)
	if len(s.Passkeys) != 1 || s.Passkeys[0].Name != "My key" || !s.Required() {
		t.Fatalf("%+v", s)
	}

	sign := func(k *ecdsa.PrivateKey, cd, ad []byte) []byte {
		h := sha256.Sum256(cd)
		sum := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
		sig, _ := ecdsa.SignASN1(rand.Reader, k, sum[:])
		return sig
	}
	ch2, _ := NewChallenge()
	cd := clientJSON("webauthn.get", ch2, origin)
	ad := authBytes("localhost", uv, 5, nil)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if Verify(env, origin, ch2, id, cd, ad, sign(other, cd, ad)) == nil {
		t.Error("another key signed in")
	}
	if Verify(env, origin, ch, id, cd, ad, sign(key, cd, ad)) == nil {
		t.Error("an answer to another challenge signed in")
	}
	if Verify(env, origin, ch2, []byte("unknown"), cd, ad, sign(key, cd, ad)) == nil {
		t.Error("an unknown credential signed in")
	}
	noUV := authBytes("localhost", flagPresent, 6, nil)
	if Verify(env, origin, ch2, id, cd, noUV, sign(key, cd, noUV)) == nil {
		t.Error("signed in without the authenticator checking who")
	}
	if err := Verify(env, origin, ch2, id, cd, ad, sign(key, cd, ad)); err != nil {
		t.Fatal(err)
	}
	// The same counter again is what a copied key would show.
	ch3, _ := NewChallenge()
	cd = clientJSON("webauthn.get", ch3, origin)
	if Verify(env, origin, ch3, id, cd, ad, sign(key, cd, ad)) == nil {
		t.Error("a counter that did not move was accepted")
	}
	if RemovePasskey(env, 0) == nil {
		t.Error("the only way to sign in must not be removable")
	}
	SetPassphrase(env, "correct horse")
	if err := RemovePasskey(env, 0); err != nil {
		t.Error(err)
	}
}

func TestPasskeyEd25519(t *testing.T) {
	env := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(pub)
	id := []byte("ed")
	ch, _ := NewChallenge()
	uv := byte(flagPresent | flagVerified)
	if err := Register(env, origin, ch, "", clientJSON("webauthn.create", ch, origin), authBytes("localhost", uv|flagAttested, 0, id), id, spki, time.Now()); err != nil {
		t.Fatal(err)
	}
	cd := clientJSON("webauthn.get", ch, origin)
	ad := authBytes("localhost", uv, 0, nil) // a counter that stays 0 is allowed: many passkeys have none
	h := sha256.Sum256(cd)
	sig := ed25519.Sign(priv, append(append([]byte(nil), ad...), h[:]...))
	for i := 0; i < 2; i++ {
		if err := Verify(env, origin, ch, id, cd, ad, sig); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := base64.RawURLEncoding.DecodeString(ch); err != nil || len(ch) != 43 {
		t.Error("challenge form")
	}
}
