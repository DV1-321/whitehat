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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/decide"
	"whitehat/internal/remediate"
	"whitehat/internal/safefile"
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
	cardName    = "member.json"
	heldFile    = "held.json"
	repoFile    = "repo.txt"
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
	if err := safefile.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return id, safefile.Write(filepath.Join(dir, keyFile), append(b, '\n'), 0o600)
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
	if err := safefile.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(t, "", " ")
	return safefile.Write(filepath.Join(dir, trustFile), append(b, '\n'), 0o600)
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
	if !ValidName(name) {
		return false, nil
	}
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
	uncRe   = regexp.MustCompile(`\\\\[^\\/\s"']+(\\[^\s"']*)?`)
	driveRe = regexp.MustCompile(`(?i)\b[a-z]:\\[^\s"']*`)
	unixRe  = regexp.MustCompile(`(^|[\s"'(=])(/[A-Za-z0-9._-]+){2,}/?`)
	spaceRe = regexp.MustCompile(`\s+`)
)

// Generalize takes out of s what points at one network: the private words
// given (host names, user names), addresses, mail addresses, account
// identifiers and personal folders. It is what a title goes through before it
// is shared. It cannot know every name, so the preview is for a person to read.
func Generalize(s string, private []string) string {
	s = mailRe.ReplaceAllString(s, "<mail>")
	s = uncRe.ReplaceAllString(s, "<share>")
	s = driveRe.ReplaceAllString(s, "<folder>")
	s = unixRe.ReplaceAllString(s, "${1}<folder>")
	s = homeRe.ReplaceAllString(s, "<folder>")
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
		s = wordPattern(w).ReplaceAllString(s, "<name>")
	}
	return strings.TrimSpace(spaceRe.ReplaceAllString(s, " "))
}

// wordPattern matches w as a whole word, in any case: the account "admin"
// must not be taken out of "administrators".
func wordPattern(w string) *regexp.Regexp {
	p := regexp.QuoteMeta(w)
	if isWord(rune(w[0])) {
		p = `\b` + p
	}
	if isWord(rune(w[len(w)-1])) {
		p += `\b`
	}
	return regexp.MustCompile(`(?i)` + p)
}

func isWord(r rune) bool {
	return r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
}

// Words are the names a charter gives that can stand inside a finding's key:
// its hosts and the ids of what it protects. Both the one who shares and the
// one who reads take their own out with KindOf, so "encryption/pc1/vault"
// here and "encryption/box/safe" there are the same kind.
func Words(c *charter.Charter) []string {
	var out []string
	if c == nil {
		return out
	}
	for _, h := range c.Hosts {
		out = append(out, h.Name)
	}
	for _, j := range c.Jewels {
		out = append(out, j.ID)
	}
	return out
}

// KindOf is a finding's key without the host it is about: "kernel/pc1/secureboot"
// on pc1 becomes "kernel/secureboot".
func KindOf(key, host string, private []string) string {
	var parts []string
next:
	for _, p := range strings.Split(key, "/") {
		if p == "" || strings.EqualFold(p, host) {
			continue
		}
		for _, w := range private {
			if strings.EqualFold(p, w) {
				parts = append(parts, "<name>")
				continue next
			}
		}
		parts = append(parts, p)
	}
	return strings.ToLower(strings.Join(parts, "/"))
}

// Kept is a decision that stays here, and why.
type Kept struct{ Kind, Why string }

// Build makes this member's bundle from the environment: the newest decision
// per kind of finding, and the counts of acting alone. words are the charter's
// names that stand in a finding's key (see Words); private are all the words
// to take out of every text (see Generalize). A decision whose kind would
// still hold a private word, or that the owner holds back, is not shared; the
// second result lists those.
func Build(env, member string, profile Profile, words, private []string, now time.Time) (*Bundle, []Kept, error) {
	ds, err := decide.Load(env)
	if err != nil {
		return nil, nil, err
	}
	held := Held(env)
	var kept []Kept
	b := &Bundle{Schema: Schema, Member: member, At: now.UTC().Truncate(24 * time.Hour), Profile: profile, Decisions: []Shared{}}
	seen := map[string]bool{}
	for i := len(ds) - 1; i >= 0 && len(b.Decisions) < maxShared; i-- {
		d := ds[i]
		s := Shared{Kind: KindOf(d.Key, d.Host, words), Category: strings.ToLower(d.Category), Severity: strings.ToLower(d.Severity),
			Title: clip(Generalize(d.Title, append(private, d.Host)), maxTitle), Verdict: d.Verdict, Month: d.At.UTC().Format("2006-01")}
		if seen[s.Kind] {
			continue
		}
		seen[s.Kind] = true
		switch {
		case held[s.Kind]:
			kept = append(kept, Kept{s.Kind, "you hold it back"})
			continue
		case Generalize(s.Kind, append(private, d.Host)) != s.Kind:
			kept = append(kept, Kept{Generalize(s.Kind, append(private, d.Host)), "its kind holds a name of your network"})
			continue
		case !validShared(&s):
			kept = append(kept, Kept{"(one decision)", "its kind or title is not in a form that can be shared"})
			continue
		}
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
	return b, kept, nil
}

// Held returns the kinds of finding the owner holds back from sharing.
func Held(env string) map[string]bool {
	out := map[string]bool{}
	var list []string
	if b, err := os.ReadFile(filepath.Join(env, Dir, heldFile)); err == nil && json.Unmarshal(b, &list) == nil {
		for _, k := range list {
			if kindRe.MatchString(k) {
				out[k] = true
			}
		}
	}
	return out
}

// Hold holds one kind of finding back from sharing, or with on false shares
// it again.
func Hold(env, kind string, on bool) error {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if !kindRe.MatchString(kind) {
		return fmt.Errorf("%q is not a kind of finding; \"whitehat pool preview\" lists yours", kind)
	}
	held := Held(env)
	if on {
		held[kind] = true
	} else {
		delete(held, kind)
	}
	list := make([]string, 0, len(held))
	for k := range held {
		list = append(list, k)
	}
	sort.Strings(list)
	dir := filepath.Join(env, Dir)
	if err := safefile.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(list, "", " ")
	return safefile.Write(filepath.Join(dir, heldFile), append(b, '\n'), 0o600)
}

// Code is a key in a form short enough to read out: twenty characters in
// five groups. Two people compare it over a call or a message they know is
// theirs, and so know the key in the shared folder is the right one.
func Code(public string) string {
	raw, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(public)))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(raw)
	h := hex.EncodeToString(sum[:10])
	return h[0:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20]
}

// card is what a member puts in the shared folder so others can find their
// key. It proves nothing by itself: a key counts only once the owner entered
// it, or confirmed its code.
type card struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// cardKey reads the key a member's folder in the shared folder offers.
func cardKey(shared, name string) (string, error) {
	if !ValidName(name) {
		return "", fmt.Errorf("%q is not a member's name", name)
	}
	path := filepath.Join(shared, membersDir, name, cardName)
	if st, err := os.Stat(path); err != nil || st.Size() > 4096 {
		return "", fmt.Errorf("%s has put no key in the shared folder yet (they run \"whitehat pool join\" and it is sent with their first sync)", name)
	}
	b, err := os.ReadFile(path)
	var c card
	if err != nil || json.Unmarshal(b, &c) != nil || c.Name != name || Code(c.Key) == "" {
		return "", fmt.Errorf("the key file of %s in the shared folder cannot be read", name)
	}
	return strings.ToLower(strings.TrimSpace(c.Key)), nil
}

// TrustByCode trusts the key name offers in the shared folder, if and only if
// its code is the one the owner typed, having got it from that person.
func TrustByCode(env, shared, name, code string) error {
	key, err := cardKey(shared, name)
	if err != nil {
		return err
	}
	norm := func(s string) string {
		return strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(s)))
	}
	if norm(code) != norm(Code(key)) || norm(code) == "" {
		return fmt.Errorf("that code does not match the key %s offers in the shared folder. Nothing was trusted. Ask %s to read their code again (\"whitehat pool status\" prints it); if it still differs, someone else put that key there", name, name)
	}
	return Trust(env, name, key)
}

// Offer is a member found in the shared folder whom the owner has not trusted.
type Offer struct{ Name, Code string }

// Offers lists the members in the shared folder whom the owner has not
// trusted, with the code of the key each offers. Names and keys there are
// anyone's word; only well-formed ones are listed, and none counts.
func Offers(env, shared string) []Offer {
	trusted := Trusted(env)
	self := ""
	if id, err := LoadIdentity(env); err == nil {
		self = id.Name
	}
	var out []Offer
	entries, _ := os.ReadDir(filepath.Join(shared, membersDir))
	for _, e := range entries {
		n := e.Name()
		if _, ok := trusted[n]; ok || !e.IsDir() || n == self || !ValidName(n) || len(out) >= 200 {
			continue
		}
		o := Offer{Name: n}
		if key, err := cardKey(shared, n); err == nil {
			o.Code = Code(key)
		}
		out = append(out, o)
	}
	return out
}

// Prepare puts into the shared folder the two files a group's repository
// needs, where they are missing: a note on what the folder is, and the git
// setting that keeps line ends as written, so signatures stay valid.
func Prepare(shared string) error {
	files := map[string]string{
		".gitattributes": "* -text\n",
		"README.md": "# whitehat pool\n\nA private folder a small group shares. Each member's whitehat writes one signed file here,\n" +
			"`members/<name>/bundle.json`: their answers about kinds of security findings, in general form,\n" +
			"with no host, user, address or note. Nobody edits these files by hand.\n\n" +
			"To join: install whitehat, clone this repository, and run `whitehat pool join`.\n",
	}
	for name, text := range files {
		path := filepath.Join(shared, name)
		if err := noLink(path); err != nil {
			return err
		}
		if _, err := os.Stat(path); err == nil {
			continue
		}
		if err := safefile.Write(path, []byte(text), 0o640); err != nil {
			return err
		}
	}
	return nil
}

// SetRepo remembers where the shared folder is, so later commands need not
// be told.
func SetRepo(env, shared string) error {
	dir := filepath.Join(env, Dir)
	if err := safefile.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return safefile.Write(filepath.Join(dir, repoFile), []byte(shared+"\n"), 0o600)
}

// Repo is the shared folder remembered by SetRepo, or "".
func Repo(env string) string {
	b, err := os.ReadFile(filepath.Join(env, Dir, repoFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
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

// noLink refuses a path that is a symbolic link. A path that does not exist
// yet is fine.
func noLink(path string) error {
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a link, which the shared folder must not hold; nothing was written. Remove it in the group's repository", path)
	}
	return nil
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
	// The shared folder holds what others committed. A link there, in place
	// of a folder or file of ours, would make these writes land elsewhere.
	for _, p := range []string{filepath.Join(shared, membersDir), dir, filepath.Join(dir, bundleName), filepath.Join(dir, cardName), filepath.Join(dir, sigName)} {
		if err := noLink(p); err != nil {
			return err
		}
	}
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if err := safefile.Write(filepath.Join(dir, bundleName), raw, 0o640); err != nil {
		return err
	}
	c, _ := json.MarshalIndent(card{Name: id.Name, Key: id.Public}, "", " ")
	if err := safefile.Write(filepath.Join(dir, cardName), append(c, '\n'), 0o640); err != nil {
		return err
	}
	return safefile.Write(filepath.Join(dir, sigName), []byte(hex.EncodeToString(sig)+"\n"), 0o640)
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
	// A hex Ed25519 signature is 128 characters; read no more than a little over that.
	sigHex, err := readAtMost(filepath.Join(dir, sigName), 1024)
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
	if err := safefile.MkdirAll(keep, 0o700); err != nil {
		return nil, err
	}
	kept, _ := json.MarshalIndent(b, "", " ")
	return b, safefile.Write(filepath.Join(keep, name+".json"), append(kept, '\n'), 0o600)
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

// readAtMost reads a file that must be no larger than n bytes, without
// reading more than that from it.
func readAtMost(path string, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, n+1))
	if err == nil && int64(len(b)) > n {
		err = fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), n)
	}
	return b, err
}
