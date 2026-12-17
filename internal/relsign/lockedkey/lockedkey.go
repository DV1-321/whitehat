// Package lockedkey keeps the private half of a release key in a file locked
// with a passphrase. Only cmd/whitehat-sign uses it: whitehat itself holds no
// private key and carries no code that reads one.
package lockedkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"whitehat/internal/relsign"
	"whitehat/internal/seal"
)

const (
	// MinPassphrase is the shortest passphrase a key is locked with.
	MinPassphrase = 14
	keyIter       = 1200000
	minIter       = 600000
	maxIter       = 20000000
)

// ErrPassphrase means the passphrase does not open the key, or the file was
// changed: the two cannot be told apart.
var ErrPassphrase = errors.New("that passphrase does not open this key (or the key file was changed)")

type lockedKey struct {
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Iter  int    `json:"iterations"`
	Salt  []byte `json:"salt"`
	Nonce []byte `json:"nonce"`
	Box   []byte `json:"box"`
}

const keyKind = "whitehat release key, locked with a passphrase, v1"

func (l lockedKey) cipher(pass string) (cipher.AEAD, error) {
	b, err := aes.NewCipher(seal.PBKDF2([]byte(pass), l.Salt, l.Iter))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// bound is what the lock covers beside the key itself.
func (l lockedKey) bound() []byte { return []byte(fmt.Sprintf("%s\n%s\n%d\n", l.Kind, l.Name, l.Iter)) }

// New makes a key and returns its public half and the text of the file
// that holds the private half, locked with pass.
func New(name, pass string) (relsign.Key, []byte, error) {
	if !relsign.ValidName(name) {
		return relsign.Key{}, nil, fmt.Errorf("a key's name is lower-case letters, digits and hyphens, not %q", name)
	}
	if utf8.RuneCountInString(pass) < MinPassphrase || len(pass) > 1024 {
		return relsign.Key{}, nil, fmt.Errorf("the passphrase needs at least %d characters", MinPassphrase)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return relsign.Key{}, nil, err
	}
	l := lockedKey{Kind: keyKind, Name: name, Iter: keyIter, Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	if _, err := rand.Read(l.Salt); err != nil {
		return relsign.Key{}, nil, err
	}
	if _, err := rand.Read(l.Nonce); err != nil {
		return relsign.Key{}, nil, err
	}
	c, err := l.cipher(pass)
	if err != nil {
		return relsign.Key{}, nil, err
	}
	l.Box = c.Seal(nil, l.Nonce, priv.Seed(), l.bound())
	b, err := json.MarshalIndent(l, "", " ")
	return relsign.Key{Name: name, Pub: pub}, append(b, '\n'), err
}

// Open opens the file New made.
func Open(file []byte, pass string) (string, ed25519.PrivateKey, error) {
	var l lockedKey
	if len(file) > 1<<16 || json.Unmarshal(file, &l) != nil || l.Kind != keyKind || !relsign.ValidName(l.Name) ||
		l.Iter < minIter || l.Iter > maxIter || len(l.Salt) != 16 || len(l.Nonce) != 12 {
		return "", nil, errors.New("this is not a file of whitehat-sign keygen")
	}
	c, err := l.cipher(pass)
	if err != nil {
		return "", nil, err
	}
	seed, err := c.Open(nil, l.Nonce, l.Box, l.bound())
	if err != nil || len(seed) != ed25519.SeedSize {
		return "", nil, ErrPassphrase
	}
	return l.Name, ed25519.NewKeyFromSeed(seed), nil
}
