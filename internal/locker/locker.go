// Package locker keeps a record of what whitehat saw when a tripwire fired,
// made so that a later change to it shows.
//
// Each entry is one line of <env>/evidence/chain.jsonl and names the SHA-256
// of the line before it. <env>/evidence/head.json names the last line, so a
// line cut off the end shows too. A short anchor of the head goes into the
// message to the owner's phone, and the head travels in this host's inventory
// (table "whitehat_chain"), where the other host keeps a witness copy and
// says when this host's record was cut, rewritten or replaced.
//
// What keeps it narrow:
//   - an append writes the two files in the evidence folder and nothing else.
//     Nothing is sent, no host is reached, and no file it is given is copied
//     or changed: only its name, size and SHA-256 are recorded;
//   - the kinds of entry are the fixed list below. Facts are short text under
//     keys whitehat's own code chose; their values come from a host and are
//     cleaned of control, format and direction characters and cut short;
//   - what leaves the computer is hashes and counts: Rows never holds a fact
//     or a file name, and Anchor is 16 hex characters and nothing else;
//   - on the other host, what arrives is untrusted. Witness drops whatever
//     is not exactly a hash, a count or a time, takes the host's name only
//     from its caller, and speaks only in the fixed sentences below;
//   - the package never asks what time it is: the caller says.
//
// What it does not prove. The record is this computer's own word, with this
// computer's own clock: it says what whitehat wrote down, not that it is true
// or when it truly happened. Anyone who can write the folder can damage the
// record, which Verify then says. The same person can do more, for no secret
// is involved: rewrite the whole chain with a head file to match, and Verify
// will find nothing wrong with it. Only two things outside this computer reveal that: the anchor in a
// message already on the owner's phone, and the witness copy on the other
// host. An entry that was never anchored or witnessed has neither. The hash
// of a file says what the file held when whitehat read it, not that nobody
// changed it before.
package locker

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"whitehat/internal/safefile"
)

const (
	// Dir is the folder of the environment that keeps the record.
	Dir = "evidence"
	// ChainName is the record: one entry a line, only ever added to.
	ChainName = "chain.jsonl"
	// HeadName names the last line of the record.
	HeadName = "head.json"
	// Table is the snapshot table in which the head travels with the inventory.
	Table = "whitehat_chain"
	// WitnessDir holds, on the assessing host, what each other host said.
	WitnessDir = "witness"

	// MaxChain is the largest record that is read, like seal.Trips.
	MaxChain = 8 << 20
	// MaxFacts, MaxValue, MaxFiles bound one entry.
	MaxFacts = 24
	MaxValue = 300 // bytes of one fact's value, and of one file name
	MaxFiles = 16
	// RowEntries is how many of the last entries' hashes travel.
	RowEntries = 20

	maxLine      = 256 << 10
	maxSmall     = 1 << 20 // head.json and a witness file
	maxRows      = 64
	maxSeq       = 999999999
	keepEntries  = 200 // entry hashes a witness copy remembers
	keepBreaks   = 50
	lockName     = "chain.lock"
	setAsideName = "chain-set-aside-"
)

// maxFileSize is the largest file an entry hashes. A larger one is recorded
// as too large.
var maxFileSize int64 = 64 << 20

// Kinds is the fixed list of what an entry can be about.
var Kinds = []string{"decoy-read", "decoy-signin", "decoy-touched", "decoy-port", "seal", "watch", "contain", "isolate", "drill", "alarm-test", "router", "ports", "admins"}

func knownKind(k string) bool {
	for _, x := range Kinds {
		if x == k {
			return true
		}
	}
	return false
}

// The words an entry uses for a file it could not hash.
const (
	FileUnreadable = "not readable"
	FileNotPlain   = "not a plain file"
	FileTooLarge   = "too large"
)

// File is one file an entry was given, as it was when the entry was written.
type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256,omitempty"`
	Size   int64  `json:"size"`
	// Problem says why there is no hash. A file is never left out silently.
	Problem string `json:"problem,omitempty"`
}

// Entry is one line of the record.
type Entry struct {
	Seq   int               `json:"seq"` // 0, 1, 2 ...
	At    time.Time         `json:"at"`  // this computer's clock, UTC
	Kind  string            `json:"kind"`
	Facts map[string]string `json:"facts,omitempty"`
	Files []File            `json:"files,omitempty"`
	// Left is how many files were given beyond MaxFiles and not hashed.
	Left int `json:"files_left_out,omitempty"`
	// Found is what was wrong with the record when this entry was added, in
	// the words of Verify. The entry after a damaged record says so for good.
	Found string `json:"found,omitempty"`
	// Prev is the SHA-256 of the line before, so a removed or changed line
	// shows. Empty in entry 0.
	Prev string `json:"prev"`
	// Genesis is a random value, in entry 0 only. Every later hash rests on
	// it, so nobody can confirm a guess of an entry from a short anchor.
	Genesis string `json:"genesis,omitempty"`
}

// Head names the last line of a record.
type Head struct {
	Seq    int    `json:"seq"`
	SHA256 string `json:"sha256"`
	// Genesis is a name of the record made from entry 0's random value. It is
	// not that value.
	Genesis string `json:"genesis"`
}

// Empty reports the head of no record.
func (h Head) Empty() bool { return h.SHA256 == "" }

func (h Head) valid() bool {
	return h.Seq >= 0 && h.Seq <= maxSeq && shaRe.MatchString(h.SHA256) && idRe.MatchString(h.Genesis)
}

type headFile struct {
	Head
	At time.Time `json:"at"`
}

var (
	shaRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idRe     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	anchorRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
	seqRe    = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})$`)
	keyRe    = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	hostRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$`)
	deviceRe = regexp.MustCompile(`^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)`)
)

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func genesisID(nonce string) string {
	return sha([]byte("whitehat evidence record\n" + nonce))[:32]
}

// Anchor is the 16 lowercase hex characters that stand for a head in a
// message to the owner's phone. It is made from the record's name, which
// rests on the random value of entry 0, and from the head: the other host's
// witness copy has both and gives the same anchor. For a head that names no
// record it is "", which ValidAnchor refuses.
func Anchor(h Head) string {
	if !h.valid() {
		return ""
	}
	return sha([]byte("whitehat evidence anchor v1\n" + h.Genesis + "\n" + strconv.Itoa(h.Seq) + "\n" + h.SHA256 + "\n"))[:16]
}

// ValidAnchor reports whether s is exactly what Anchor makes.
func ValidAnchor(s string) bool { return anchorRe.MatchString(s) }

// cleanText makes text from a host fit to be kept and shown on one line:
// control characters and line separators become spaces, format characters
// (zero width, and those that turn the direction of text, such as U+202E) are
// removed, and the rest is cut to max bytes.
func cleanText(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r), r == 0x2028, r == 0x2029:
			return ' '
		case unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		i := max
		for i > 0 && !utf8.RuneStart(s[i]) {
			i--
		}
		s = strings.TrimSpace(s[:i])
	}
	return s
}

func cleanFacts(facts map[string]string) (map[string]string, error) {
	if len(facts) > MaxFacts {
		return nil, fmt.Errorf("an evidence entry holds at most %d facts", MaxFacts)
	}
	if len(facts) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(facts))
	for k, v := range facts {
		if !keyRe.MatchString(k) {
			return nil, errors.New("the name of a fact is 1 to 32 of the characters a-z, 0-9 and _")
		}
		out[k] = cleanText(v, MaxValue)
	}
	return out, nil
}

func hashFile(path string) File {
	f := File{Name: cleanText(filepath.ToSlash(path), MaxValue)}
	st, err := os.Stat(path)
	if err != nil {
		f.Problem = FileUnreadable
		return f
	}
	f.Size = st.Size()
	if !st.Mode().IsRegular() {
		f.Size, f.Problem = 0, FileNotPlain
		return f
	}
	if f.Size > maxFileSize {
		f.Problem = FileTooLarge
		return f
	}
	in, err := os.Open(path)
	if err != nil {
		f.Problem = FileUnreadable
		return f
	}
	defer in.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(in, maxFileSize+1))
	switch {
	case err != nil:
		f.Problem = FileUnreadable
	case n > maxFileSize: // it grew while it was read
		f.Size, f.Problem = n, FileTooLarge
	default:
		f.Size, f.SHA256 = n, hex.EncodeToString(h.Sum(nil))
	}
	return f
}

// state is what the two files hold.
type state struct {
	exists  bool // something is at the record's name
	hasHead bool // something is at the head file's name
	size    int64
	shas    []string // the hash of each line; the index is its seq
	nonce   string
	at      time.Time // of the last entry
	problem string
	// broken: the record itself cannot be added to. Without it a problem is
	// only a head file that disagrees.
	broken bool
}

func (s *state) head() Head {
	if s.broken || len(s.shas) == 0 {
		return Head{}
	}
	return Head{Seq: len(s.shas) - 1, SHA256: s.shas[len(s.shas)-1], Genesis: genesisID(s.nonce)}
}

func parseLine(l []byte) (Entry, bool) {
	var e Entry
	if len(l) == 0 || len(l) > maxLine {
		return e, false
	}
	d := json.NewDecoder(bytes.NewReader(l))
	d.DisallowUnknownFields()
	if d.Decode(&e) != nil {
		return e, false
	}
	if _, err := d.Token(); err != io.EOF {
		return e, false
	}
	ok := e.Seq >= 0 && e.Seq <= maxSeq && !e.At.IsZero() && knownKind(e.Kind) &&
		(e.Prev == "" || shaRe.MatchString(e.Prev)) && (e.Genesis == "" || idRe.MatchString(e.Genesis))
	return e, ok
}

func load(env string) state {
	var s state
	dir := filepath.Join(env, Dir)
	hp, cp := filepath.Join(dir, HeadName), filepath.Join(dir, ChainName)
	if _, err := os.Lstat(hp); err == nil {
		s.hasHead = true
	}
	fail := func(why string) state {
		s.problem, s.broken = why, true
		return s
	}
	st, err := os.Lstat(cp)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if s.hasHead {
			return fail("the record is gone and its head file is still there: the record was deleted")
		}
		return s
	case err != nil:
		s.exists = true
		return fail("the record cannot be read")
	}
	s.exists, s.size = true, st.Size()
	switch {
	case !st.Mode().IsRegular():
		return fail("the record is not a plain file")
	case st.Size() > MaxChain:
		return fail("the record is too large to be one")
	}
	raw, err := os.ReadFile(cp)
	switch {
	case err != nil:
		return fail("the record cannot be read")
	case len(raw) > MaxChain:
		return fail("the record is too large to be one")
	case len(raw) == 0:
		return fail("the record is empty: its entries were removed")
	case raw[len(raw)-1] != '\n':
		return fail("the last line of the record is not complete")
	}
	prev := ""
	for i, l := range bytes.Split(raw[:len(raw)-1], []byte("\n")) {
		e, ok := parseLine(l)
		switch {
		case !ok, (i == 0) != (e.Genesis != ""):
			return fail(fmt.Sprintf("line %d of the record is not readable", i+1))
		case e.Seq != i:
			return fail(fmt.Sprintf("line %d of the record is out of order: an entry was removed, added or repeated", i+1))
		case e.Prev != prev:
			return fail(fmt.Sprintf("line %d of the record does not follow the line before it: a line was removed or changed", i+1))
		}
		if i == 0 {
			s.nonce = e.Genesis
		}
		prev = sha(l)
		s.shas = append(s.shas, prev)
		s.at = e.At
	}
	s.problem = s.headProblem(hp)
	return s
}

// headProblem compares a record that is whole in itself with its head file.
func (s *state) headProblem(hp string) string {
	st, err := os.Lstat(hp)
	if errors.Is(err, fs.ErrNotExist) {
		return "the head file of the record is gone"
	}
	const unreadable = "the head file of the record is not readable"
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxSmall {
		return unreadable
	}
	b, err := os.ReadFile(hp)
	if err != nil {
		return unreadable
	}
	var h headFile
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&h) != nil || !h.valid() {
		return unreadable
	}
	is := s.head()
	switch {
	case h.Genesis != is.Genesis:
		return "the head file names another record than this one: the record was replaced"
	case h.Seq > is.Seq:
		return "the record has fewer entries than its head file says: entries were removed from its end"
	case h.Seq < is.Seq:
		return "the record has more entries than its head file says: the head file was not updated, or an old one was put back"
	case h.SHA256 != is.SHA256:
		return "the last entry of the record is not the one its head file names: it was changed"
	}
	return ""
}

// Verify walks the record and says what is wrong with it: a line that does
// not follow the one before, a gap or repeat in the numbering, a line that is
// not an entry, a file too large to be the record, a head file that
// disagrees (which is how a line cut off the end shows), or a head file left
// without a record. Empty: nothing is wrong, as far as this computer can
// tell. A folder with neither file has no record yet: the head is Empty and
// there is no problem. The head is that of the record as it stands; it is
// Empty when the record cannot be walked.
func Verify(env string) (Head, string) {
	s := load(env)
	return s.head(), s.problem
}

var (
	mu sync.Mutex // one append at a time in this process
	// A lock file keeps two processes apart. It is held for the time of one
	// small write, so one that is still there after lockTries is left over
	// from a process that died, and is taken over.
	lockTries = 200
	lockPause = 10 * time.Millisecond
)

func lock(dir string) (unlock func()) {
	p := filepath.Join(dir, lockName)
	take := func() (bool, error) {
		f, err := safefile.Create(p, 0o640)
		if err != nil {
			return false, err
		}
		f.Close()
		return true, nil
	}
	release := func() { os.Remove(p) }
	for i := 0; i < lockTries; i++ {
		ok, err := take()
		if ok {
			return release
		}
		if !errors.Is(err, fs.ErrExist) {
			// The lock cannot be made here. Evidence is written all the same.
			return func() {}
		}
		time.Sleep(lockPause)
	}
	os.Remove(p)
	if ok, _ := take(); ok {
		return release
	}
	return func() {}
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Append adds one entry to the record of env and rewrites the head file.
// files are paths; each is recorded with its size and SHA-256, or with the
// reason there is none. An unknown kind, a fact name outside [a-z0-9_]{1,32}
// and more than MaxFacts facts are refused, and nothing is written.
//
// A damaged record does not stop an entry from being written: that is when
// one matters. When only the head file disagrees the entry is added and its
// Found says what was wrong. When the record itself cannot be added to (a
// broken line, not a plain file, full) it is renamed to chain-set-aside-...
// in the same folder and a new record is started, whose entry 0 says in Found
// why. The other host's witness copy then reports a record that was started
// again. Call Verify first to learn of a problem before it is written over.
func Append(env, kind string, facts map[string]string, files []string, now time.Time) (Head, error) {
	if !knownKind(kind) {
		return Head{}, fmt.Errorf("%q is not a kind of evidence entry; the kinds are: %s", cleanText(kind, 40), strings.Join(Kinds, ", "))
	}
	clean, err := cleanFacts(facts)
	if err != nil {
		return Head{}, err
	}
	e := Entry{At: now.UTC().Truncate(time.Second), Kind: kind, Facts: clean}
	for i, p := range files {
		if i == MaxFiles {
			e.Left = len(files) - MaxFiles
			break
		}
		e.Files = append(e.Files, hashFile(p)) // before the lock: this can take long
	}
	dir := filepath.Join(env, Dir)
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return Head{}, err
	}
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		return Head{}, fmt.Errorf("%s is not a folder; nothing was written to it", dir)
	}
	mu.Lock()
	defer mu.Unlock()
	defer lock(dir)()

	cp := filepath.Join(dir, ChainName)
	s := load(env)
	setAside := func(why string) error {
		tag, err := randomHex(4)
		if err != nil {
			return err
		}
		name := setAsideName + now.UTC().Format("20060102T150405Z") + "-" + tag + ".jsonl"
		if err := os.Rename(cp, filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("the evidence record is damaged (%s) and could not be set aside: %w", why, err)
		}
		s = state{}
		return nil
	}
	e.Found = s.problem
	if s.broken {
		if s.exists {
			if err := setAside(s.problem); err != nil {
				return Head{}, err
			}
		}
		s = state{}
	}
	var line []byte
	build := func() error {
		e.Seq, e.Prev, e.Genesis = len(s.shas), "", ""
		if e.Seq == 0 {
			if s.nonce, err = randomHex(16); err != nil {
				return err
			}
			e.Genesis = s.nonce
		} else {
			e.Prev = s.shas[e.Seq-1]
		}
		line, err = json.Marshal(e)
		return err
	}
	if err := build(); err != nil {
		return Head{}, err
	}
	if s.size+int64(len(line))+1 > MaxChain || e.Seq >= maxSeq {
		e.Found = "the record reached its size limit and was set aside"
		if err := setAside(e.Found); err != nil {
			return Head{}, err
		}
		if err := build(); err != nil {
			return Head{}, err
		}
	}
	f, err := safefile.Append(cp, 0o640)
	if err != nil {
		return Head{}, err
	}
	_, err = f.Write(append(line, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return Head{}, err
	}
	h := Head{Seq: e.Seq, SHA256: sha(line), Genesis: genesisID(s.nonce)}
	b, _ := json.Marshal(headFile{Head: h, At: e.At})
	if err := safefile.Write(filepath.Join(dir, HeadName), append(b, '\n'), 0o640); err != nil {
		return h, fmt.Errorf("the entry was written, and the head file could not be: %w", err)
	}
	return h, nil
}

// Rows is what travels in the inventory as table Table: the record's name,
// how many entries it has, the hash of the last one and its time, and the
// hashes of the last RowEntries entries. Never a fact, never a file name.
// No record: no rows. A record Verify finds a problem with: one row that
// says so and nothing else, for nothing else in it is worth witnessing.
func Rows(env string) []map[string]string {
	s := load(env)
	if !s.exists && !s.hasHead {
		return nil
	}
	if s.problem != "" {
		return []map[string]string{{"kind": "head", "state": "broken"}}
	}
	h := s.head()
	rows := []map[string]string{{"kind": "head", "state": "ok", "genesis": h.Genesis, "seq": strconv.Itoa(h.Seq),
		"sha256": h.SHA256, "at": s.at.UTC().Format(time.RFC3339)}}
	first := len(s.shas) - RowEntries
	if first < 0 {
		first = 0
	}
	for i := first; i < len(s.shas); i++ {
		rows = append(rows, map[string]string{"kind": "entry", "seq": strconv.Itoa(i), "sha256": s.shas[i]})
	}
	return rows
}

// What Witness says. Each is a whole sentence of whitehat's own; nothing a
// host sent is ever part of one.
const (
	ProblemMalformed   = "part of what this host sent about its evidence record was not readable and was left out"
	ProblemNoHead      = "what this host sent about its evidence record was not readable, so nothing could be compared"
	ProblemBroken      = "this host says its own evidence record does not verify"
	ProblemGone        = "this host had an evidence record before and sent none this time"
	ProblemGenesis     = "this host's evidence record is another one than before: it was started again from nothing"
	ProblemBack        = "this host's evidence record has fewer entries than it had before: entries were removed from its end"
	ProblemHead        = "this host's evidence record has as many entries as before and another last entry: it was rewritten"
	ProblemEntry       = "an earlier entry of this host's evidence record is not the one it was before: the record was rewritten"
	ProblemWitnessLost = "the witness copy kept here for this host was not readable, so what it said before is not known; a new copy was started"
)

var breakWords = map[string]bool{ProblemGenesis: true, ProblemBack: true, ProblemHead: true, ProblemEntry: true, ProblemWitnessLost: true}

// Link is the hash of one entry of another host's record.
type Link struct {
	Seq    int    `json:"seq"`
	SHA256 string `json:"sha256"`
}

// Break is one time another host's record was not what it had been.
type Break struct {
	At   time.Time `json:"at"` // by the clock of the host that keeps the copy
	What string    `json:"what"`
}

// Seen is the witness copy: what another host last said about its record.
// All of it is that host's word.
type Seen struct {
	Host    string    `json:"host"`
	Genesis string    `json:"genesis"`
	Seq     int       `json:"seq"`
	SHA256  string    `json:"sha256"`
	At      time.Time `json:"at"`         // of its last entry, by its own clock
	First   time.Time `json:"first_seen"` // by the clock here
	Seen    time.Time `json:"seen"`
	Entries []Link    `json:"entries"`
	// Breaks stay after the copy has moved on to what the host says now.
	Breaks []Break `json:"breaks,omitempty"`
}

// Head is the head the other host named.
func (s Seen) Head() Head { return Head{Seq: s.Seq, SHA256: s.SHA256, Genesis: s.Genesis} }

func validHost(h string) bool {
	return hostRe.MatchString(h) && !strings.Contains(h, "..") && !deviceRe.MatchString(h)
}

// readSeen reads a witness copy. The folder may be writable by others, so
// the copy is checked like anything else from outside. lost: something is
// there and it is not a witness copy.
func readSeen(dir, host string) (seen Seen, had, lost bool) {
	p := filepath.Join(dir, WitnessDir, host+".json")
	st, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return Seen{}, false, false
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxSmall {
		return Seen{}, false, true
	}
	b, err := os.ReadFile(p)
	if err != nil || json.Unmarshal(b, &seen) != nil || seen.Host != host || !seen.Head().valid() ||
		len(seen.Entries) > keepEntries || len(seen.Breaks) > keepBreaks {
		return Seen{}, false, true
	}
	have := map[int]bool{}
	for _, l := range seen.Entries {
		if l.Seq < 0 || l.Seq > seen.Seq || have[l.Seq] || !shaRe.MatchString(l.SHA256) || (l.Seq == seen.Seq && l.SHA256 != seen.SHA256) {
			return Seen{}, false, true
		}
		have[l.Seq] = true
	}
	for _, br := range seen.Breaks {
		if !breakWords[br.What] {
			return Seen{}, false, true
		}
	}
	return seen, true, false
}

// Witnessed returns the witness copy kept in dir for a host, if there is one
// that is readable.
func Witnessed(dir, host string) (Seen, bool) {
	if !validHost(host) {
		return Seen{}, false
	}
	seen, had, _ := readSeen(dir, host)
	return seen, had
}

type statement struct {
	genesis string
	seq     int
	sha     string
	at      time.Time
	entries map[int]string
}

// parseRows reads the rows Rows wrote, on the side that only has the
// inventory. bad counts what was dropped.
func parseRows(rows []map[string]string) (st statement, hasHead, broken bool, bad int) {
	if len(rows) > maxRows {
		bad += len(rows) - maxRows
		rows = rows[:maxRows]
	}
	var links []Link
	for _, row := range rows {
		switch row["kind"] {
		case "head":
			if hasHead || broken {
				bad++
				continue
			}
			if len(row) == 2 && row["state"] == "broken" {
				broken = true
				continue
			}
			at, err := time.Parse(time.RFC3339, row["at"])
			if len(row) != 6 || row["state"] != "ok" || !idRe.MatchString(row["genesis"]) || !seqRe.MatchString(row["seq"]) ||
				!shaRe.MatchString(row["sha256"]) || err != nil || at.UTC().Format(time.RFC3339) != row["at"] {
				bad++
				continue
			}
			n, _ := strconv.Atoi(row["seq"])
			st, hasHead = statement{genesis: row["genesis"], seq: n, sha: row["sha256"], at: at.UTC()}, true
		case "entry":
			if len(row) != 3 || !seqRe.MatchString(row["seq"]) || !shaRe.MatchString(row["sha256"]) {
				bad++
				continue
			}
			n, _ := strconv.Atoi(row["seq"])
			links = append(links, Link{n, row["sha256"]})
		default:
			bad++
		}
	}
	if !hasHead || broken {
		return statement{}, hasHead && !broken, broken, bad
	}
	st.entries = map[int]string{st.seq: st.sha}
	for _, l := range links {
		was, dup := st.entries[l.Seq]
		switch {
		case l.Seq > st.seq, l.Seq <= st.seq-RowEntries, dup && was != l.SHA256:
			bad++
		default:
			st.entries[l.Seq] = l.SHA256
		}
	}
	return st, true, false, bad
}

// Witness runs on the assessing host. It keeps what another host said about
// its record in <dir>/witness/<host>.json and compares it with what that host
// said before: fewer entries, as many entries with another last one, an
// earlier entry whose hash changed, another record altogether, or none at
// all where there was one. rows are untrusted: a field that is not exactly a
// hash, a count or a time makes its row be dropped, and that is said. host
// is the name the inventory was filed under, never a row's.
//
// A break is reported when it is seen and kept in the copy's Breaks. The
// copy then moves on to what the host says now, so the same break is not
// reported again at every assessment. When the host sends nothing, or says
// its record does not verify, the copy is kept as it was and the problem is
// said each time.
//
// What it cannot see: a change to an entry older than the hashes both
// statements hold (the last RowEntries each time, up to 200 remembered), and
// anything done to the record before the first time it was witnessed.
func Witness(dir, host string, rows []map[string]string, now time.Time) (problems []string, err error) {
	if !validHost(host) {
		return nil, errors.New("that is not a host name a witness copy can be kept under")
	}
	prev, had, lost := readSeen(dir, host)
	if len(rows) == 0 {
		if had {
			problems = append(problems, ProblemGone)
		}
		return problems, nil
	}
	st, hasHead, broken, bad := parseRows(rows)
	if bad > 0 {
		problems = append(problems, ProblemMalformed)
	}
	switch {
	case broken:
		return append(problems, ProblemBroken), nil
	case !hasHead:
		return append(problems, ProblemNoHead), nil
	}
	at := now.UTC().Truncate(time.Second)
	next := Seen{Host: host, Genesis: st.genesis, Seq: st.seq, SHA256: st.sha, At: st.at, First: at, Seen: at}
	known := st.entries
	var breaks []string
	if lost {
		breaks = append(breaks, ProblemWitnessLost)
	}
	if had {
		next.First, next.Breaks = prev.First, prev.Breaks
		old := map[int]string{prev.Seq: prev.SHA256}
		for _, l := range prev.Entries {
			old[l.Seq] = l.SHA256
		}
		switch {
		case prev.Genesis != st.genesis:
			breaks = append(breaks, ProblemGenesis)
		default:
			if st.seq < prev.Seq {
				breaks = append(breaks, ProblemBack)
			}
			if st.seq == prev.Seq && st.sha != prev.SHA256 {
				breaks = append(breaks, ProblemHead)
			}
			for seq, sum := range st.entries {
				if was, ok := old[seq]; ok && was != sum && !(seq == st.seq && seq == prev.Seq) {
					breaks = append(breaks, ProblemEntry)
					break
				}
			}
		}
		if len(breaks) == 0 {
			for seq, sum := range old {
				if _, ok := known[seq]; !ok {
					known[seq] = sum
				}
			}
		}
	}
	for _, b := range breaks {
		next.Breaks = append(next.Breaks, Break{At: at, What: b})
	}
	if n := len(next.Breaks) - keepBreaks; n > 0 {
		next.Breaks = next.Breaks[n:]
	}
	for seq, sum := range known {
		next.Entries = append(next.Entries, Link{seq, sum})
	}
	sort.Slice(next.Entries, func(i, j int) bool { return next.Entries[i].Seq < next.Entries[j].Seq })
	if n := len(next.Entries) - keepEntries; n > 0 {
		next.Entries = next.Entries[n:]
	}
	problems = append(problems, breaks...)
	wdir := filepath.Join(dir, WitnessDir)
	if err := safefile.MkdirAll(wdir, 0o750); err != nil {
		return problems, err
	}
	if st, err := os.Lstat(wdir); err != nil || !st.IsDir() {
		return problems, fmt.Errorf("%s is not a folder; nothing was written to it", wdir)
	}
	b, _ := json.MarshalIndent(next, "", " ")
	return problems, safefile.Write(filepath.Join(wdir, host+".json"), append(b, '\n'), 0o640)
}

// Find looks for the entry an anchor was made at: the anchor in a message on
// the owner's phone names the record as it ended then. ok is false when no
// entry of the record as it is now gives that anchor, which means the record
// was rewritten or replaced since, or the anchor is of another record.
func Find(env, anchor string) (seq int, ok bool) {
	if !ValidAnchor(anchor) {
		return 0, false
	}
	s := load(env)
	if s.broken || len(s.shas) == 0 {
		return 0, false
	}
	id := genesisID(s.nonce)
	for i, sum := range s.shas {
		if Anchor(Head{Seq: i, SHA256: sum, Genesis: id}) == anchor {
			return i, true
		}
	}
	return 0, false
}
