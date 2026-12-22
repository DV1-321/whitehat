// Package seal lets the owner sign the charter with a passphrase, so that a
// change to it that the owner did not sign switches whitehat's powers off.
//
// The charter decides everything whitehat may change: whether it acts alone,
// which protections it switches on, whether it may cut the network or reach
// another host. Whoever can write that file can widen those powers, and an
// attacker on the computer usually can. A sealed charter is trusted only while
// it is the one the owner signed. When it is not, whitehat ignores the changed
// file and keeps to the charter as it was sealed, of which the seal holds a
// copy: a change can then neither widen what whitehat may do nor switch off
// what the owner told it to do. (The two opt-in switches, share_decisions and
// notifications, are the exception: see SameButSwitches.) If that copy is gone too, whitehat changes
// nothing at all. An earlier seal of the owner's that somebody put back is a
// broken seal as well (see mark.go). Either way it writes down what it found and says so.
//
// The key is made from the passphrase and is never stored. The seal holds the
// public half, so anyone can check a seal and only the passphrase can make
// one. A short name of the key is also kept beside the program ("the pin"),
// where on a normal install only an administrator can write: without it,
// somebody could delete the seal or replace it with their own.
//
// What this does not do: stop an administrator. Whoever controls the computer
// can replace whitehat itself with a program that ignores the seal. The seal
// makes a change by anyone less than that fail safe and leave a record.
package seal

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"whitehat/internal/safefile"
)

const (
	// File is the seal, in the agent folder of the environment folder.
	File = "seal.json"
	// TripLog is the record of every time the seal was found broken.
	TripLog = "seal-trips.jsonl"
	// EvidenceDir holds a copy of each charter that broke the seal.
	EvidenceDir = "seal-evidence"
	// CopyName is the charter as it was sealed, beside the seal. The seal
	// holds its hash, so a changed copy is not used.
	CopyName = "seal-charter.md"
	// PinName is the file beside the program that names each sealed folder's key.
	PinName = "seal-pins.json"
	// MinPassphrase is the shortest passphrase a seal is made with.
	MinPassphrase = 12

	agentDir = "agent"
	iter     = 600000
	maxFile  = 1 << 20
)

// PinDir is the folder of the pin file. Empty: the folder of this program.
var PinDir = ""

// Unsafe says why somebody who is not an administrator could change a file,
// or "" when they cannot. The command sets it; nil means "not known".
var Unsafe func(path string) string

// SameButSwitches says whether two charters are the same apart from the two
// opt-in switches, share_decisions and notifications. Those two say what
// leaves the computer in a fixed form, not what whitehat may change on it,
// and the owner decided (2026-12-05) that they are not under the seal: a
// charter that differs from the sealed one only there is still intact. The
// charter package sets this; nil means every difference breaks the seal.
var SameButSwitches func(sealed, now []byte) bool

// Seal is the signed statement in the seal file.
type Seal struct {
	Version int       `json:"version"`
	Made    time.Time `json:"made"`
	Salt    string    `json:"salt"`
	Iter    int       `json:"iterations"`
	Key     string    `json:"key"`     // the public half
	Charter string    `json:"charter"` // SHA-256 of CHARTER.md as sealed
	// Notify records whether the sealed charter allowed messages to the
	// owner's phone, so that a charter changed to forbid them cannot silence
	// the message about that change.
	Notify bool `json:"notify"`
	// Program is for the owner's information: a new version of whitehat is
	// not a broken seal.
	Program    string `json:"program,omitempty"`
	ProgramSHA string `json:"program_sha256,omitempty"`
	Sig        string `json:"signature"`
}

func (s *Seal) message() []byte {
	return []byte(fmt.Sprintf("whitehat seal v%d\n%s\n%s\n%d\n%s\n%s\n%t\n%s\n%s\n",
		s.Version, s.Made.UTC().Format(time.RFC3339), s.Salt, s.Iter, s.Key, s.Charter, s.Notify, s.Program, s.ProgramSHA))
}

// Status is what a check of the seal found.
type Status struct {
	Sealed bool
	// Broken says why the charter is not the one the owner sealed. Empty with
	// Sealed: intact.
	Broken []string
	Made   time.Time
	// Switched: the charter is the sealed one except for the two opt-in
	// switches, which are not under the seal.
	Switched bool
	KeyID    string // a short name of the key
	// Pinned: the key's name is also kept beside the program. PinProblem says
	// why that copy is not safe from a person without administrator rights.
	Pinned     bool
	PinProblem string
	Notify     bool
	// CharterSHA is the charter as it is now.
	CharterSHA string
	// ProgramChanged: whitehat itself is another file than when the seal was
	// made. That is what an update looks like; it is said, not acted on.
	ProgramChanged bool
}

// Intact reports a seal that holds.
func (s Status) Intact() bool { return s.Sealed && len(s.Broken) == 0 }

// Tripped reports a seal that is broken.
func (s Status) Tripped() bool { return s.Sealed && len(s.Broken) > 0 }

// Why is the reasons in one sentence.
func (s Status) Why() string { return strings.Join(s.Broken, "; ") }

// PBKDF2 makes a 32-byte key from a passphrase (RFC 8018, HMAC-SHA-256).
func PBKDF2(pass, salt []byte, n int) []byte {
	h := hmac.New(sha256.New, pass)
	h.Write(salt)
	h.Write([]byte{0, 0, 0, 1})
	u := h.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < n; i++ {
		h.Reset()
		h.Write(u)
		u = h.Sum(u[:0])
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

func keyFrom(pass string, salt []byte, n int) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(PBKDF2([]byte(pass), salt, n))
}

func keyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func fileSHA(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if st.Size() > 64<<20 {
		return "", errors.New("too large")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func envKey(env string) string {
	if abs, err := filepath.Abs(env); err == nil {
		env = abs
	}
	return strings.ToLower(filepath.Clean(env))
}

func pinPath() string {
	dir := PinDir
	if dir == "" {
		exe, err := os.Executable()
		if err != nil {
			return ""
		}
		dir = filepath.Dir(exe)
	}
	return filepath.Join(dir, PinName)
}

func readPins() map[string]string {
	pins := map[string]string{}
	p := pinPath()
	if p == "" {
		return pins
	}
	if st, err := os.Stat(p); err != nil || st.Size() > maxFile {
		return pins
	}
	if b, err := os.ReadFile(p); err == nil {
		json.Unmarshal(b, &pins)
	}
	return pins
}

func writePins(pins map[string]string) error {
	p := pinPath()
	if p == "" {
		return errors.New("the folder of the program is not known")
	}
	b, _ := json.MarshalIndent(pins, "", " ")
	return safefile.Write(p, append(b, '\n'), 0o644)
}

func load(env string) (*Seal, error) {
	p := filepath.Join(env, agentDir, File)
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxFile {
		return nil, errors.New("the seal file is too large to be one")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var s Seal
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, errors.New("the seal file is not readable")
	}
	return &s, nil
}

// verify checks the seal's own signature.
func (s *Seal) verify() bool {
	pub, err1 := hex.DecodeString(s.Key)
	sig, err2 := hex.DecodeString(s.Sig)
	return err1 == nil && err2 == nil && len(pub) == ed25519.PublicKeySize && s.Version == 1 && ed25519.Verify(pub, s.message(), sig)
}

// Check reads the seal of an environment folder and says whether the charter
// is the one the owner sealed. It writes nothing.
func Check(env string) Status {
	var st Status
	pin, pinned := readPins()[envKey(env)]
	st.Pinned = pinned
	if pinned && Unsafe != nil {
		st.PinProblem = Unsafe(pinPath())
	}
	st.CharterSHA, _ = fileSHA(filepath.Join(env, "CHARTER.md"))
	s, err := load(env)
	if err != nil {
		if os.IsNotExist(err) {
			if pinned {
				st.Sealed, st.KeyID = true, pin
				st.Broken = append(st.Broken, "the seal file is gone, and this folder was sealed")
			}
			return st
		}
		st.Sealed = true
		st.Broken = append(st.Broken, err.Error())
		return st
	}
	st.Sealed, st.Made, st.Notify = true, s.Made, s.Notify
	if !s.verify() {
		st.Broken = append(st.Broken, "the seal file was changed after it was made")
		st.Notify = false // an unsigned word is nobody's word
		return st
	}
	pub, _ := hex.DecodeString(s.Key)
	st.KeyID = keyID(pub)
	if pinned && pin != st.KeyID {
		st.Broken = append(st.Broken, "the seal was made with another passphrase than the one this folder was first sealed with")
	}
	if s.stale(env) {
		st.Broken = append(st.Broken, "the seal is an earlier one than this folder was last seen with: an older charter was put back with its seal")
	}
	switch {
	case st.CharterSHA == "":
		st.Broken = append(st.Broken, "CHARTER.md cannot be read")
	case st.CharterSHA != s.Charter && onlySwitches(env, st.CharterSHA):
		st.Switched = true
	case st.CharterSHA != s.Charter:
		st.Broken = append(st.Broken, "CHARTER.md was changed after it was sealed")
	}
	if s.Program != "" {
		if exe, err := os.Executable(); err == nil && strings.EqualFold(filepath.Clean(exe), filepath.Clean(s.Program)) {
			if sum, err := fileSHA(exe); err == nil && sum != s.ProgramSHA {
				st.ProgramChanged = true
			}
		}
	}
	return st
}

// onlySwitches reports a charter that differs from the sealed one in nothing
// but the owner's two opt-in switches.
func onlySwitches(env, sum string) bool {
	if SameButSwitches == nil {
		return false
	}
	sealed, ok := SealedCharter(env)
	if !ok {
		return false
	}
	p := filepath.Join(env, "CHARTER.md")
	if st, err := os.Stat(p); err != nil || st.Size() > maxFile {
		return false
	}
	now, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	// The bytes compared are the bytes that were hashed, not a file that
	// was put in their place in between.
	if got := sha256.Sum256(now); hex.EncodeToString(got[:]) != sum {
		return false
	}
	return SameButSwitches(sealed, now)
}

// SealedCharter returns the charter as the owner sealed it, when the seal
// still verifies and the copy is the one it names. That is what whitehat
// keeps to while the charter itself is not the owner's word.
func SealedCharter(env string) ([]byte, bool) {
	s, err := load(env)
	if err != nil || !s.verify() || s.stale(env) {
		return nil, false
	}
	if pin, pinned := readPins()[envKey(env)]; pinned {
		if pub, _ := hex.DecodeString(s.Key); keyID(pub) != pin {
			return nil, false
		}
	}
	p := filepath.Join(env, agentDir, CopyName)
	if st, err := os.Stat(p); err != nil || st.Size() > maxFile {
		return nil, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != s.Charter {
		return nil, false
	}
	return b, true
}

// ErrPassphrase means the passphrase is not the one the folder was sealed with.
var ErrPassphrase = errors.New("that is not the passphrase this folder was sealed with")

// existingKey returns the salt and key a new seal must match: those of a
// seal that still verifies, or failing that only the pinned name.
func existingKey(env string) (salt []byte, n int, id string) {
	if s, err := load(env); err == nil && s.verify() {
		pub, _ := hex.DecodeString(s.Key)
		salt, _ = hex.DecodeString(s.Salt)
		return salt, s.Iter, keyID(pub)
	}
	return nil, 0, ""
}

// Make seals the charter as it is now. A folder that is already sealed takes
// only the passphrase it was sealed with. notify says whether the charter
// being sealed allows messages to the owner.
func Make(env, pass string, notify bool, now time.Time) (Status, error) {
	return MakeFor(env, pass, "", notify, now)
}

// MakeFor is Make for a caller that has shown or written one charter and
// means that one: want is its SHA-256 in hex. A charter that is another one
// by now is not sealed.
func MakeFor(env, pass, want string, notify bool, now time.Time) (Status, error) {
	if utf8.RuneCountInString(pass) < MinPassphrase || len(pass) > 1024 {
		return Status{}, fmt.Errorf("a seal needs a passphrase of at least %d characters", MinPassphrase)
	}
	sum, err := fileSHA(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return Status{}, fmt.Errorf("the charter cannot be read: %w", err)
	}
	if want != "" && sum != want {
		return Status{}, errors.New("the charter changed while it was being sealed; nothing was sealed")
	}
	pins := readPins()
	pin, pinned := pins[envKey(env)]
	salt, n, id := existingKey(env)
	if salt == nil {
		if pinned {
			// The seal file is gone or was changed, and only the passphrase's
			// key can say who may seal again: without the salt it cannot be
			// made, so the owner must remove the pin as an administrator.
			return Status{}, fmt.Errorf("this folder was sealed and its seal file is gone or changed, so the passphrase cannot be checked. If that was you, delete this folder's line from %s as an administrator and seal again", pinPath())
		}
		salt, n = make([]byte, 16), iter
		if _, err := rand.Read(salt); err != nil {
			return Status{}, err
		}
	}
	key := keyFrom(pass, salt, n)
	pub := key.Public().(ed25519.PublicKey)
	if id != "" && keyID(pub) != id || pinned && keyID(pub) != pin {
		return Status{}, ErrPassphrase
	}
	s := Seal{Version: 1, Made: now.UTC().Truncate(time.Second), Salt: hex.EncodeToString(salt), Iter: n, Key: hex.EncodeToString(pub), Charter: sum, Notify: notify}
	if exe, err := os.Executable(); err == nil {
		if psum, err := fileSHA(exe); err == nil {
			s.Program, s.ProgramSHA = exe, psum
		}
	}
	s.Sig = hex.EncodeToString(ed25519.Sign(key, s.message()))
	b, _ := json.MarshalIndent(s, "", " ")
	if err := safefile.MkdirAll(filepath.Join(env, agentDir), 0o750); err != nil {
		return Status{}, err
	}
	// The copy is what whitehat keeps to while the seal is broken. It is
	// written from the same bytes that were hashed.
	text, err := safefile.Read(filepath.Join(env, "CHARTER.md"), maxFile)
	if err != nil {
		return Status{}, err
	}
	if got := sha256.Sum256(text); hex.EncodeToString(got[:]) != sum {
		return Status{}, errors.New("the charter changed while it was being sealed; nothing was sealed")
	}
	if err := safefile.Write(filepath.Join(env, agentDir, CopyName), text, 0o640); err != nil {
		return Status{}, err
	}
	if err := safefile.Write(filepath.Join(env, agentDir, File), append(b, '\n'), 0o640); err != nil {
		return Status{}, err
	}
	var pinErr error
	if !pinned {
		pins[envKey(env)] = keyID(pub)
		pinErr = writePins(pins)
	}
	Note(env)
	st := Check(env)
	if pinErr != nil {
		return st, fmt.Errorf("the charter is sealed, but the key's name could not be written beside the program (%v). Run this once as an administrator; until then somebody could delete the seal unnoticed", pinErr)
	}
	return st, nil
}

// Verify says whether pass is the passphrase this folder's seal was made
// with. It writes nothing.
func Verify(env, pass string) error {
	salt, n, id := existingKey(env)
	if salt == nil {
		return errors.New("there is no seal here that the passphrase can be checked against")
	}
	if keyID(keyFrom(pass, salt, n).Public().(ed25519.PublicKey)) != id {
		return ErrPassphrase
	}
	return nil
}

// Remove takes the seal off. It needs the passphrase.
func Remove(env, pass string) error {
	salt, n, id := existingKey(env)
	if salt == nil {
		return errors.New("there is no seal here that the passphrase can be checked against")
	}
	if keyID(keyFrom(pass, salt, n).Public().(ed25519.PublicKey)) != id {
		return ErrPassphrase
	}
	pins := readPins()
	if _, ok := pins[envKey(env)]; ok {
		delete(pins, envKey(env))
		if err := writePins(pins); err != nil {
			return fmt.Errorf("the key's name beside the program could not be removed (%v); run this as an administrator", err)
		}
	}
	os.Remove(filepath.Join(env, agentDir, CopyName))
	return os.Remove(filepath.Join(env, agentDir, File))
}

// OffMark is the note, in the agent folder, that the owner was told phone
// messages were switched off since the seal was made.
const OffMark = "notify-off-told"

// OffNews says whether to tell the owner that phone messages are off. off is
// whether they are switched off now while the seal, still intact, was made
// with them on. It is true once for each time they are switched off: while
// they stay off the note keeps it quiet, and switching them on again, or
// sealing again, removes the note. Call OffTold after the message went.
func OffNews(env string, off bool) bool { return news(env, OffMark, off) }

// OffTold notes that the message about switched-off phone messages went.
func OffTold(env string, now time.Time) error { return told(env, OffMark, now) }

// ShareMark is the note that the owner was told sharing was switched on
// since the seal was made.
const ShareMark = "share-on-told"

// ShareNews is OffNews for the other switch that is not under the seal: on
// is whether share_decisions says pool now while the sealed charter, still
// intact, did not. Call ShareTold after the message went.
func ShareNews(env string, on bool) bool { return news(env, ShareMark, on) }

// ShareTold notes that the message about switched-on sharing went.
func ShareTold(env string, now time.Time) error { return told(env, ShareMark, now) }

func news(env, mark string, is bool) bool {
	p := filepath.Join(env, agentDir, mark)
	if !is {
		os.Remove(p)
		return false
	}
	_, err := os.Stat(p)
	return os.IsNotExist(err)
}

func told(env, mark string, now time.Time) error {
	if err := safefile.MkdirAll(filepath.Join(env, agentDir), 0o750); err != nil {
		return err
	}
	return safefile.Write(filepath.Join(env, agentDir, mark), []byte(now.UTC().Format(time.RFC3339)+"\n"), 0o640)
}

// Trip is one line of the record.
type Trip struct {
	At      time.Time `json:"at"`
	Broken  []string  `json:"broken"`            // empty: found intact again
	Charter string    `json:"charter,omitempty"` // SHA-256 of the charter that was found
	Copy    string    `json:"copy,omitempty"`    // where a copy of it was kept
	KeyID   string    `json:"key,omitempty"`
	User    string    `json:"user,omitempty"` // who whitehat ran as when it noticed
	Prev    string    `json:"previous"`       // SHA-256 of the line before, so a removed line shows
}

// tripMax is the most of the record whitehat reads. It grows by one line each
// time the seal breaks or is whole again, so a real one stays far below this;
// a file of gigabytes put there in its name must not be read into memory.
const tripMax = 8 << 20

// errTripsTooLarge is the answer for a record over tripMax.
var errTripsTooLarge = errors.New("the record of broken seals (" + TripLog + ") is larger than 8 MB, which whitehat does not read; look at it, and move it away if it is not whitehat's own")

// readTrips reads the record. A record that is not there is empty.
func readTrips(env string) ([]byte, error) {
	f, err := os.Open(filepath.Join(env, agentDir, TripLog))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, tripMax+1))
	if err != nil {
		return nil, err
	}
	if len(b) > tripMax {
		return nil, errTripsTooLarge
	}
	return b, nil
}

// Trips reads the record.
func Trips(env string) []Trip {
	b, err := readTrips(env)
	if err != nil {
		return nil
	}
	var out []Trip
	for _, l := range strings.Split(string(b), "\n") {
		var t Trip
		if strings.TrimSpace(l) != "" && json.Unmarshal([]byte(l), &t) == nil {
			out = append(out, t)
		}
	}
	return out
}

// Record writes down a broken seal once for each state it is found in, with a
// copy of the charter that broke it, and writes down when it is intact again.
// isNew is true the first time this breakage is seen: that is when to tell
// the owner.
func Record(env string, st Status, user string, now time.Time) (isNew bool, err error) {
	if !st.Sealed {
		return false, nil
	}
	p := filepath.Join(env, agentDir, TripLog)
	raw, err := readTrips(env)
	if err != nil {
		return false, err // adding to a record that was not read would break its chain
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	var last Trip
	prev := ""
	if l := lines[len(lines)-1]; strings.TrimSpace(l) != "" {
		json.Unmarshal([]byte(l), &last)
		sum := sha256.Sum256([]byte(l))
		prev = hex.EncodeToString(sum[:])
	}
	same := strings.Join(last.Broken, "\n") == strings.Join(st.Broken, "\n") && (len(st.Broken) == 0 || last.Charter == st.CharterSHA)
	if same && (len(st.Broken) > 0 || len(raw) > 0) || len(st.Broken) == 0 && len(raw) == 0 {
		return false, nil
	}
	t := Trip{At: now.UTC().Truncate(time.Second), Broken: st.Broken, KeyID: st.KeyID, User: user, Prev: prev}
	if len(st.Broken) > 0 {
		t.Charter = st.CharterSHA
		// The charter is the owner's rules, not a secret: a copy of the one
		// that broke the seal is what shows afterwards what was attempted.
		if src := filepath.Join(env, "CHARTER.md"); st.CharterSHA != "" {
			if info, err := os.Stat(src); err == nil && info.Size() <= maxFile {
				if b, err := safefile.Read(src, maxFile); err == nil {
					dir := filepath.Join(env, agentDir, EvidenceDir)
					name := "charter-" + st.CharterSHA[:12] + ".md"
					if safefile.MkdirAll(dir, 0o750) == nil && safefile.Write(filepath.Join(dir, name), b, 0o440) == nil {
						t.Copy = filepath.ToSlash(filepath.Join(agentDir, EvidenceDir, name))
					}
				}
			}
		}
	}
	b, _ := json.Marshal(t)
	if err := safefile.MkdirAll(filepath.Join(env, agentDir), 0o750); err != nil {
		return false, err
	}
	f, err := safefile.Append(p, 0o640)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return false, err
	}
	return len(st.Broken) > 0, nil
}

// ChainProblem checks that no line of the record was removed or changed: each
// line names the hash of the one before it. Empty: the record is whole.
func ChainProblem(env string) string {
	raw, err := readTrips(env)
	if errors.Is(err, errTripsTooLarge) {
		return err.Error()
	}
	if err != nil || raw == nil { // no record yet; an emptied one is not whole
		return ""
	}
	prev := ""
	for i, l := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		var t Trip
		if json.Unmarshal([]byte(l), &t) != nil {
			return fmt.Sprintf("line %d of the record is not readable", i+1)
		}
		if t.Prev != prev {
			return fmt.Sprintf("line %d of the record does not follow the line before it: a line was removed or changed", i+1)
		}
		sum := sha256.Sum256([]byte(l))
		prev = hex.EncodeToString(sum[:])
	}
	return ""
}
