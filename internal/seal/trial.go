package seal

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/safefile"
)

// Trial seals the charter of a made-up folder with a key that is thrown away
// at once, for the drill (internal/drill): it then changes the charter and
// sees whether that is noticed. Nothing is written outside the folder: no pin
// beside the program and no mark. A folder that is sealed already is refused,
// so this cannot stand in for the owner's passphrase.
func Trial(env string, now time.Time) error {
	if _, err := os.Lstat(filepath.Join(env, agentDir, File)); err == nil {
		return errors.New("this folder is sealed already")
	}
	if _, pinned := readPins()[envKey(env)]; pinned {
		return errors.New("this folder was sealed before")
	}
	text, err := safefile.Read(filepath.Join(env, "CHARTER.md"), maxFile)
	if err != nil {
		return err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(text)
	s := Seal{Version: 1, Made: now.UTC().Truncate(time.Second), Salt: "00", Iter: 1, Key: hex.EncodeToString(pub), Charter: hex.EncodeToString(sum[:])}
	s.Sig = hex.EncodeToString(ed25519.Sign(key, s.message()))
	b, _ := json.MarshalIndent(s, "", " ")
	if err := safefile.MkdirAll(filepath.Join(env, agentDir), 0o750); err != nil {
		return err
	}
	if err := safefile.Write(filepath.Join(env, agentDir, CopyName), text, 0o640); err != nil {
		return err
	}
	return safefile.Write(filepath.Join(env, agentDir, File), append(b, '\n'), 0o640)
}
