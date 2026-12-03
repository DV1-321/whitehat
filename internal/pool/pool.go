// Package pool lets people who each run whitehat on their own network share
// what they decided, without sharing their networks.
//
// What leaves a computer is one small signed file, the bundle:
//
//   - the owner's decisions in general form: the kind of finding, its
//     category and severity, its title with names taken out, the answer
//     ("expected" or "unexpected") and the month. No host name, user name,
//     address, personal path, evidence, lookup result or note of the owner;
//   - how often whitehat switched each protection back on by itself in the
//     last 30 days, as counts;
//   - a coarse profile: the whitehat version and the operating system.
//
// "whitehat pool preview" prints exactly that file before anything is shared.
//
// How it travels: whitehat only reads and writes files in a folder, which is
// a clone of a private git repository the group shares. git moves it; whitehat
// opens no connection for this and holds no credentials.
//
// Whom to believe: each member signs their bundle with their own key. A
// bundle counts only if its signature matches a key the owner entered with
// "whitehat pool trust", by hand, having got it from that person. Nothing in
// the shared folder can add a member.
//
// What a bundle may do here: inform. Its content is other people's word about
// other networks. It is read as untrusted, kept apart from the owner's own
// decisions, and shown labelled as theirs, to the owner and to a model that
// investigates. It answers no question, closes no finding, and never adds to
// what whitehat does alone.
//
// All of it is off until the charter says "share_decisions | pool".
package pool

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"whitehat/internal/decide"
	"whitehat/internal/remediate"
)

const (
	// Schema identifies the bundle format.
	Schema = "whitehat.pool/v1"
	// Dir is the folder of the environment that keeps the key, the trusted
	// keys and the verified copies of other members' bundles.
	Dir = "pool"

	keyFile     = "key.json"
	trustFile   = "trusted.json"
	peersDir    = "peers"
	membersDir  = "members" // in the shared folder
	bundleName  = "bundle.json"
	sigName     = "bundle.sig"
	maxBundle   = 1 << 20
	maxShared   = 2000
	maxTitle    = 160
	aloneWindow = 30 * 24 * time.Hour
)

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	kindRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._/<>-]{0,199}$`)
	wordRe = regexp.MustCompile(`^[a-z0-9][a-z0-9 ._-]{0,39}$`)
	monRe  = regexp.MustCompile(`^20\d\d-(0[1-9]|1[0-2])$`)
)

// ValidName reports whether s can be a member's name.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// Shared is one decision in the form that leaves the computer.
type Shared struct {
	Kind     string `json:"kind"`
	Category string `json:"category,omitempty"`
	Severity string `json:"severity,omitempty"`
	Title    string `json:"title"`
	Verdict  string `json:"verdict"` // expected or unexpected
	Month    string `json:"month"`   // 2026-12
}

// AloneCount is how often one protection was switched back on by whitehat
// acting alone.
type AloneCount struct {
	Control string `json:"control"`
	Fixed   int    `json:"fixed"`
	Failed  int    `json:"failed,omitempty"`
}

// Profile is the little a member says about their setup.
type Profile struct {
	Whitehat string `json:"whitehat,omitempty"`
	OS       string `json:"os,omitempty"`
}

// Bundle is everything one member shares.
type Bundle struct {
	Schema    string       `json:"schema"`
	Member    string       `json:"member"`
	At        time.Time    `json:"at"`
	Profile   Profile      `json:"profile"`
	Decisions []Shared     `json:"decisions"`
	Alone     []AloneCount `json:"alone,omitempty"`
}

// Identity is this member's name and key pair.
type Identity struct {
	Name    string `json:"name"`
	Private string `json:"private"` // hex seed; never leaves the folder
	Public  string `json:"public"`
}

// Init makes this environment a member: a name and a new key pair. It refuses
// to replace an identity that exists.
func Init(env, name string) (*Identity, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("a member's name is lowercase letters, digits and dashes, at most 32, not %q", name)
	}
	if id, err := LoadIdentity(env); err == nil {
		return nil, fmt.Errorf("this environment is already the member %q; its key is in %s", id.Name, filepath.Join(env, Dir, keyFile))
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	id := &Identity{Name: name, Private: hex.EncodeToString(priv.Seed()), Public: hex.EncodeToString(pub)}
	b, _ := json.MarshalIndent(id, "", " ")
	dir := filepath.Join(env, Dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return id, os.WriteFile(filepath.Join(dir, keyFile), append(b, '\n'), 0o600)
}

// LoadIdentity reads this member's name and key.
func LoadIdentity(env string) (*Identity, error) {
	b, err := os.ReadFile(filepath.Join(env, Dir, keyFile))
	if err != nil {
		return nil, err
	}
	var id Identity
	if json.Unmarshal(b, &id) != nil || !ValidName(id.Name) {
		return nil, fmt.Errorf("%s cannot be read", filepath.Join(env, Dir, keyFile))
	}
	seed, err := hex.DecodeString(id.Private)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s holds no usable key", filepath.Join(env, Dir, keyFile))
	}
	id.Public = hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	return &id, nil
}

// Trusted returns the keys the owner entered, by member name.
func Trusted(env string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(filepath.Join(env, Dir, trustFile))
	if err != nil || json.Unmarshal(b, &out) != nil {
		return map[string]string{}
	}
	for name, key := range out {
		if k, err := hex.DecodeString(key); !ValidName(name) || err != nil || len(k) != ed25519.PublicKeySize {
			delete(out, name)
		}
	}
	return out
}

func saveTrusted(env string, t map[string]string) error {
	dir := filepath.Join(env, Dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(t, "", " ")
	return os.WriteFile(filepath.Join(dir, trustFile), append(b, '\n'), 0o600)
}

// Trust records that bundles signed with key are name's. Only a person calls
// this, with a key that person got from the member.
func Trust(env, name, key string) error {
	key = strings.ToLower(strings.TrimSpace(key))
	if k, err := hex.DecodeString(key); !ValidName(name) || err != nil || len(k) != ed25519.PublicKeySize {
		return fmt.Errorf("trusting a member needs their name and their key (64 hex characters, from \"whitehat pool init\" or \"pool status\" on their computer)")
	}
	if id, err := LoadIdentity(env); err == nil && id.Name == name {
		return fmt.Errorf("%q is this environment's own name", name)
	}
	t := Trusted(env)
	t[name] = key
	return saveTrusted(env, t)
}

// Distrust forgets a member's key and what was kept of their bundle.
func Distrust(env, name string) (bool, error) {
	t := Trusted(env)
	if _, ok := t[name]; !ok {
		return false, nil
	}
	delete(t, name)
	os.Remove(filepath.Join(env, Dir, peersDir, name+".json"))
	return true, saveTrusted(env, t)
}

var (
	ipRe    = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
	ip6Re   = regexp.MustCompile(`(?i)\b[0-9a-f]{1,4}(:[0-9a-f]{0,4}){3,7}\b`)
	macRe   = regexp.MustCompile(`(?i)\b[0-9a-f]{2}([:-][0-9a-f]{2}){5}\b`)
	mailRe  = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	homeRe  = regexp.MustCompile(`(?i)([a-z]:\\users\\|/home/|/users/)[^\\/\s"']+`)
	sidRe   = regexp.MustCompile(`\bS-1-\d+(-\d+){2,}\b`)
	spaceRe = regexp.MustCompile(`\s+`)
)

// Generalize takes out of s what points at one network: the private words
// given (host names, user names), addresses, mail addresses, account
// identifiers and personal folders. It is what a title goes through before it
// is shared. It cannot know every name, so the preview is for a person to read.
func Generalize(s string, private []string) string {
	s = mailRe.ReplaceAllString(s, "<mail>")
	s = homeRe.ReplaceAllString(s, "${1}<user>")
	s = macRe.ReplaceAllString(s, "<mac>")
	s = ipRe.ReplaceAllString(s, "<address>")
	s = ip6Re.ReplaceAllString(s, "<address>")
	s = sidRe.ReplaceAllString(s, "<account>")
	words := append([]string(nil), private...)
	sort.Slice(words, func(i, j int) bool { return len(words[i]) > len(words[j]) }) // longest first
	for _, w := range words {
		if len(w) < 3 {
			continue // too short to tell from ordinary text
		}
		s = regexp.MustCompile(`(?i)`+regexp.QuoteMeta(w)).ReplaceAllString(s, "<name>")
	}
	return strings.TrimSpace(spaceRe.ReplaceAllString(s, " "))
}

// KindOf is a finding's key without the host it is about: "kernel/pc1/secureboot"
// on pc1 becomes "kernel/secureboot".
func KindOf(key, host string, private []string) string {
	var parts []string
	for _, p := range strings.Split(key, "/") {
		if p != "" && !strings.EqualFold(p, host) {
			parts = append(parts, p)
		}
	}
	return strings.ToLower(Generalize(strings.Join(parts, "/"), private))
}

// Build makes this member's bundle from the environment: the newest decision
// per kind of finding, and the counts of acting alone. private are the words
// to take out of every text (see Generalize).
func Build(env, member string, profile Profile, private []string, now time.Time) (*Bundle, error) {
	ds, err := decide.Load(env)
	if err != nil {
		return nil, err
	}
	b := &Bundle{Schema: Schema, Member: member, At: now.UTC().Truncate(24 * time.Hour), Profile: profile, Decisions: []Shared{}}
	seen := map[string]bool{}
	for i := len(ds) - 1; i >= 0 && len(b.Decisions) < maxShared; i-- {
		d := ds[i]
		s := Shared{Kind: KindOf(d.Key, d.Host, append(private, d.Host)), Category: strings.ToLower(d.Category), Severity: strings.ToLower(d.Severity),
			Title: clip(Generalize(d.Title, append(private, d.Host)), maxTitle), Verdict: d.Verdict, Month: d.At.UTC().Format("2006-01")}
		if seen[s.Kind] || !validShared(&s) {
			continue
		}
		seen[s.Kind] = true
		b.Decisions = append(b.Decisions, s)
	}
	counts := map[string]*AloneCount{}
	for _, a := range remediate.Alone(env, now.Add(-aloneWindow)) {
		c := counts[a.Control.ID]
		if c == nil {
			c = &AloneCount{Control: a.Control.ID}
			counts[a.Control.ID] = c
		}
		if a.Fixed {
			c.Fixed++
		} else {
			c.Failed++
		}
	}
	for _, c := range remediate.SafeControls() {
		if n := counts[c.ID]; n != nil {
			b.Alone = append(b.Alone, *n)
		}
	}
	return b, nil
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}

// validShared checks one shared decision, on the way out and on the way in.
func validShared(s *Shared) bool {
	return kindRe.MatchString(s.Kind) && decide.ValidVerdict(s.Verdict) && monRe.MatchString(s.Month) &&
		(s.Category == "" || wordRe.MatchString(s.Category)) && (s.Severity == "" || wordRe.MatchString(s.Severity)) &&
		s.Title != "" && len([]rune(s.Title)) <= maxTitle && !strings.ContainsAny(s.Title, "\r\n\x00")
}

// clean reads a bundle that came from elsewhere and keeps what can stand.
func clean(b *Bundle, member string) (*Bundle, error) {
	if b.Schema != Schema {
		return nil, fmt.Errorf("schema %q, want %q", b.Schema, Schema)
	}
	if b.Member != member {
		return nil, fmt.Errorf("it says it is from %q", b.Member)
	}
	out := &Bundle{Schema: Schema, Member: member, At: b.At.UTC(), Decisions: []Shared{}}
	if v := strings.ToLower(b.Profile.Whitehat); wordRe.MatchString(v) {
		out.Profile.Whitehat = v
	}
	if v := strings.ToLower(b.Profile.OS); wordRe.MatchString(v) {
		out.Profile.OS = v
	}
	for _, s := range b.Decisions {
		if len(out.Decisions) >= maxShared {
			break
		}
		s.Kind, s.Category, s.Severity = strings.ToLower(s.Kind), strings.ToLower(s.Category), strings.ToLower(s.Severity)
		s.Title = strings.TrimSpace(spaceRe.ReplaceAllString(strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			return r
		}, s.Title), " "))
		if validShared(&s) {
			out.Decisions = append(out.Decisions, s)
		}
	}
	safe := map[string]bool{}
	for _, c := range remediate.SafeControls() {
		safe[c.ID] = true
	}
	for _, a := range b.Alone {
		if safe[a.Control] && a.Fixed >= 0 && a.Fixed <= 10000 && a.Failed >= 0 && a.Failed <= 10000 {
			out.Alone = append(out.Alone, a)
			delete(safe, a.Control) // once each
		}
	}
	return out, nil
}

// Publish signs the bundle and writes it into the shared folder, under this
// member's name.
func Publish(shared string, id *Identity, b *Bundle) error {
	seed, err := hex.DecodeString(id.Private)
	if err != nil || len(seed) != ed25519.SeedSize {
		return fmt.Errorf("this environment has no usable key")
	}
	raw, err := json.MarshalIndent(b, "", " ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), raw)
	dir := filepath.Join(shared, membersDir, id.Name)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, bundleName), raw, 0o640); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, sigName), []byte(hex.EncodeToString(sig)+"\n"), 0o640)
}

// Received says what happened to one member's bundle on the way in.
type Received struct {
	Member    string
	Decisions int
	Problem   string // why it was not taken; "" when it was
}

// Receive reads the bundles of the trusted members from the shared folder,
// checks each signature, and keeps a cleaned copy in the environment. A
// folder of a name the owner did not trust is not opened. A bundle older than
// the one already kept is refused, so an old file cannot be put back.
func Receive(env, shared string) ([]Received, int) {
	trusted := Trusted(env)
	self := ""
	if id, err := LoadIdentity(env); err == nil {
		self = id.Name
	}
	strangers := 0
	if entries, err := os.ReadDir(filepath.Join(shared, membersDir)); err == nil {
		for _, e := range entries {
			if _, ok := trusted[e.Name()]; e.IsDir() && !ok && e.Name() != self {
				strangers++
			}
		}
	}
	names := make([]string, 0, len(trusted))
	for n := range trusted {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []Received
	for _, name := range names {
		r := Received{Member: name}
		b, err := receiveOne(env, shared, name, trusted[name])
		if err != nil {
			r.Problem = err.Error()
		} else {
			r.Decisions = len(b.Decisions)
		}
		out = append(out, r)
	}
	return out, strangers
}

func receiveOne(env, shared, name, key string) (*Bundle, error) {
	dir := filepath.Join(shared, membersDir, name)
	st, err := os.Stat(filepath.Join(dir, bundleName))
	if err != nil {
		return nil, fmt.Errorf("has shared nothing yet")
	}
	if st.Size() > maxBundle {
		return nil, fmt.Errorf("its bundle is larger than %d KB", maxBundle>>10)
	}
	raw, err := os.ReadFile(filepath.Join(dir, bundleName))
	if err != nil {
		return nil, err
	}
	// git on Windows may hand the file back with CRLF line ends. The signature
	// is over the file as it was written, with LF.
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	sigHex, err := os.ReadFile(filepath.Join(dir, sigName))
	if err != nil {
		return nil, fmt.Errorf("its bundle is not signed")
	}
	sig, err1 := hex.DecodeString(strings.TrimSpace(string(sigHex)))
	pub, err2 := hex.DecodeString(key)
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(pub), raw, sig) {
		return nil, fmt.Errorf("the signature does not match the key you trust for this member; the bundle was not taken")
	}
	var in Bundle
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("its bundle cannot be read")
	}
	b, err := clean(&in, name)
	if err != nil {
		return nil, err
	}
	if b.At.After(time.Now().UTC().Add(48 * time.Hour)) {
		return nil, fmt.Errorf("its bundle is dated in the future")
	}
	if old := peer(env, name); old != nil && b.At.Before(old.At) {
		return nil, fmt.Errorf("its bundle is older than the one already kept")
	}
	keep := filepath.Join(env, Dir, peersDir)
	if err := os.MkdirAll(keep, 0o700); err != nil {
		return nil, err
	}
	kept, _ := json.MarshalIndent(b, "", " ")
	return b, os.WriteFile(filepath.Join(keep, name+".json"), append(kept, '\n'), 0o600)
}

func peer(env, name string) *Bundle {
	b, err := os.ReadFile(filepath.Join(env, Dir, peersDir, name+".json"))
	if err != nil {
		return nil
	}
	var in Bundle
	if json.Unmarshal(b, &in) != nil {
		return nil
	}
	out, err := clean(&in, name)
	if err != nil {
		return nil
	}
	return out
}

// Peers returns the kept bundles of the members the owner still trusts, by
// name. They were verified when they were received.
func Peers(env string) []*Bundle {
	trusted := Trusted(env)
	names := make([]string, 0, len(trusted))
	for n := range trusted {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []*Bundle
	for _, n := range names {
		if b := peer(env, n); b != nil {
			out = append(out, b)
		}
	}
	return out
}

// Said counts what the members answered about one kind of finding: how many
// expect it and how many do not. Each member counts once.
func Said(peers []*Bundle, kind string) (expected, unexpected int) {
	for _, b := range peers {
		for _, d := range b.Decisions { // newest first
			if d.Kind == kind {
				if d.Verdict == "expected" {
					expected++
				} else {
					unexpected++
				}
				break
			}
		}
	}
	return
}

// SaidText is Said in words, or "" when no member answered about that kind.
// It names nobody: who answered what stays in the pool's files.
func SaidText(peers []*Bundle, kind string) string {
	e, u := Said(peers, kind)
	if e+u == 0 {
		return ""
	}
	who := "people you share decisions with"
	if e+u == 1 {
		who = "person you share decisions with"
	}
	return fmt.Sprintf("%d %s answered about this kind of finding on their own network: %d expect it, %d do not. That is their network and their answer, not yours.", e+u, who, e, u)
}
