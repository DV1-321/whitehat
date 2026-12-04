// Package incident keeps a case file for a host that shows signs of an
// attack: what was seen, which files are the evidence (with their SHA-256), and
// a fixed list of steps for the owner, with a note of who saw each one done.
//
// What keeps it narrow:
//   - a case is a file in the environment folder (cases/<id>.json). Opening,
//     marking and closing one writes that file and nothing else: no host is
//     reached and nothing on a host is changed;
//   - the steps and their words are the fixed list below. No model, feed or
//     host adds a step or words one;
//   - whitehat marks a step only when the environment folder itself shows it
//     (a newer inventory, an answer of the owner, the isolation record). The
//     other steps are the owner's to mark;
//   - only the owner closes a case, with a note. A closed case is kept.
//
// The steps are advice to a person. They are not a forensic procedure, and
// the evidence list is a record of which files whitehat had, not proof that
// nobody changed them before it hashed them.
package incident

import (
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
	"unicode"
)

// Dir is the folder of the environment that keeps the cases.
const Dir = "cases"

// Step is one thing to do in a case.
type Step struct {
	ID   string
	Text string // HOST and DATE are replaced
	How  string // ENV and HOST are replaced; may be empty
	// Sees: whitehat can tell from the environment folder that it was done.
	Sees bool
}

// Steps is the fixed list, in the order to do them.
var Steps = []Step{
	{"isolate", "Take HOST off the network: pull the cable or switch off Wi-Fi. Leave it switched on.",
		"On the computer whitehat runs on, when the charter allows it: whitehat isolate -env ENV", true},
	{"collect", "Collect an inventory from HOST before you change anything on it. It is the record of what was there.",
		"On HOST, as administrator (root on Linux): whitehat collect, then copy the file into the inventory folder.", true},
	{"explain", "Go through every sign and say whether you expected it. Only you know.",
		"\"Questions for you\" on the overview, or: whitehat decisions -env ENV -key <finding> -verdict expected|unexpected", true},
	{"accounts", "If one sign is left that you cannot explain: from another device, change the passwords of the accounts used on HOST, your email account first, and sign their other sessions out.", "", false},
	{"clean", "If one sign is left that you cannot explain: reinstall HOST, or restore it from a backup made before DATE. Removing the one program you found is not enough.", "", false},
	{"confirm", "When HOST is back on the network, collect from it again. The signs must be gone.",
		"After the collection: whitehat agent -env ENV", true},
}

// Evidence is one file the case rests on, as it was when the case was opened.
type Evidence struct {
	Path   string `json:"path"` // relative to the environment folder
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// Seen is one thing the live watch recorded, copied into the case.
type Seen struct {
	At     time.Time `json:"at"`
	What   string    `json:"what"`
	Detail string    `json:"detail,omitempty"` // from the host: data, not words of whitehat
	Action string    `json:"action,omitempty"`
}

// Done says a step was done, and who says so.
type Done struct {
	Step string    `json:"step"`
	At   time.Time `json:"at"`
	By   string    `json:"by"` // "you" or "whitehat"
	Note string    `json:"note,omitempty"`
}

// Case is one case file.
type Case struct {
	ID     string    `json:"id"`
	Host   string    `json:"host"`
	Opened time.Time `json:"opened"`
	Source string    `json:"source"` // assessment, watch or you
	// First is when the earliest sign was seen; the backup to restore from
	// must be older.
	First    time.Time  `json:"first_sign"`
	Signs    []string   `json:"signs"`
	Keys     []string   `json:"findings,omitempty"` // the findings that are the signs
	Seen     []Seen     `json:"seen,omitempty"`
	Evidence []Evidence `json:"evidence,omitempty"`
	Done     []Done     `json:"done,omitempty"`
	Closed   time.Time  `json:"closed,omitempty"`
	Note     string     `json:"note,omitempty"` // the owner's, on opening or closing
}

var (
	idRe   = regexp.MustCompile(`^\d{8}T\d{4}Z-[a-z0-9][a-z0-9._-]{0,62}$`)
	hostRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
)

// ValidID reports whether s can be the name of a case.
func ValidID(s string) bool { return idRe.MatchString(s) && !strings.Contains(s, "..") }

// clean makes text from a file or a person fit for one line of a terminal.
func clean(s string, max int) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "..."
	}
	return s
}

// Open reports whether the case is still open.
func (c *Case) Open() bool { return c.Closed.IsZero() }

// IsDone reports whether a step is marked.
func (c *Case) IsDone(step string) bool {
	for _, d := range c.Done {
		if d.Step == step {
			return true
		}
	}
	return false
}

// Progress is how many of the steps are marked.
func (c *Case) Progress() (done, total int) {
	for _, s := range Steps {
		if c.IsDone(s.ID) {
			done++
		}
	}
	return done, len(Steps)
}

// Words puts the case's host, date and folder into a step's fixed words.
func (c *Case) Words(s, env string) string {
	date := c.First
	if date.IsZero() {
		date = c.Opened
	}
	return strings.NewReplacer("HOST", c.Host, "DATE", date.UTC().Format("2006-01-02"), "ENV", env).Replace(s)
}

// Next is the first step not marked yet.
func (c *Case) Next() (Step, bool) {
	for _, s := range Steps {
		if !c.IsDone(s.ID) {
			return s, true
		}
	}
	return Step{}, false
}

// Mark records that a step was done. Marking it again changes nothing.
func (c *Case) Mark(step, by, note string, now time.Time) error {
	if !c.Open() {
		return fmt.Errorf("case %s is closed", c.ID)
	}
	for _, s := range Steps {
		if s.ID == step {
			if !c.IsDone(step) {
				c.Done = append(c.Done, Done{Step: step, At: now.UTC(), By: by, Note: clean(note, 300)})
			}
			return nil
		}
	}
	var ids []string
	for _, s := range Steps {
		ids = append(ids, s.ID)
	}
	return fmt.Errorf("there is no step %q; the steps are: %s", step, strings.Join(ids, ", "))
}

// Close ends the case. The note is the owner's account of how it ended.
func (c *Case) Close(note string, now time.Time) error {
	note = clean(note, 300)
	switch {
	case !c.Open():
		return fmt.Errorf("case %s is already closed", c.ID)
	case note == "":
		return fmt.Errorf("closing a case needs a note that says how it ended, for example: -note \"all signs explained: I installed the service myself\"")
	}
	c.Closed, c.Note = now.UTC(), note
	return nil
}

// Facts is what the environment folder shows, for See.
type Facts struct {
	Local     string               // the charter name of the computer whitehat runs on
	Isolated  bool                 // that computer is cut off the network now
	Watching  int                  // signs the live watch sees there now; -1: no running watch
	Collected map[string]time.Time // each host's newest inventory
	Assessed  time.Time            // the newest assessment
	Decided   map[string]bool      // findings the owner has answered about, on the evidence they rest on now
	Likely    map[string]bool      // hosts the newest assessment calls a likely compromise
}

// See marks the steps the environment folder shows were done, and returns
// their names.
func (c *Case) See(f Facts, now time.Time) (marked []string) {
	if !c.Open() {
		return nil
	}
	collected := f.Collected[c.Host]
	see := map[string]bool{
		"isolate": c.Host == f.Local && f.Isolated,
		"collect": collected.After(c.Opened),
		"confirm": collected.After(c.Opened) && f.Assessed.After(collected) && !f.Likely[c.Host] &&
			(c.Host != f.Local || (!f.Isolated && f.Watching <= 0)),
	}
	if len(c.Keys) > 0 {
		all := true
		for _, k := range c.Keys {
			all = all && f.Decided[k]
		}
		see["explain"] = all
	}
	why := map[string]string{
		"isolate": "the isolation record says this computer is cut off the network",
		"collect": "an inventory collected after the case was opened is in the folder",
		"explain": "you have answered about every finding that was a sign",
		"confirm": "the newest assessment of a later inventory no longer calls this a likely compromise",
	}
	for _, s := range Steps {
		// confirm is looked at last, so it can rest on what was just marked.
		if s.Sees && see[s.ID] && !c.IsDone(s.ID) {
			if s.ID == "confirm" && !(c.IsDone("collect") && c.IsDone("explain")) {
				continue
			}
			c.Done = append(c.Done, Done{Step: s.ID, At: now.UTC(), By: "whitehat", Note: why[s.ID]})
			marked = append(marked, s.ID)
		}
	}
	return marked
}

// Hash records a file of the environment folder as evidence.
func Hash(env, rel string) (Evidence, error) {
	rel = filepath.ToSlash(filepath.Clean(rel))
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "../") || rel == ".." {
		return Evidence{}, fmt.Errorf("%s is not inside the environment folder", rel)
	}
	f, err := os.Open(filepath.Join(env, filepath.FromSlash(rel)))
	if err != nil {
		return Evidence{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return Evidence{}, err
	}
	return Evidence{Path: rel, SHA256: hex.EncodeToString(h.Sum(nil)), Bytes: n}, nil
}

// Verify says, for each file of the evidence, whether it is still as it was:
// "unchanged", "CHANGED" or "MISSING".
func (c *Case) Verify(env string) []string {
	out := make([]string, len(c.Evidence))
	for i, e := range c.Evidence {
		switch now, err := Hash(env, e.Path); {
		case err != nil:
			out[i] = "MISSING"
		case now.SHA256 != e.SHA256:
			out[i] = "CHANGED"
		default:
			out[i] = "unchanged"
		}
	}
	return out
}

// New starts a case for a host. It is not written until Save.
func New(host, source string, signs []string, now time.Time) (*Case, error) {
	if !hostRe.MatchString(host) {
		return nil, fmt.Errorf("%q is not a host name as the charter writes them", host)
	}
	c := &Case{ID: now.UTC().Format("20060102T1504Z") + "-" + host, Host: host, Opened: now.UTC(), Source: source, First: now.UTC()}
	for _, s := range signs {
		if s = clean(s, 200); s != "" {
			c.Signs = append(c.Signs, s)
		}
	}
	sort.Strings(c.Signs)
	return c, nil
}

// Save writes the case into the environment folder.
func (c *Case) Save(env string) error {
	if !ValidID(c.ID) {
		return fmt.Errorf("%q is not the name of a case", c.ID)
	}
	dir := filepath.Join(env, Dir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := filepath.Join(dir, c.ID+".json.tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, c.ID+".json"))
}

// Load reads every case of the environment, oldest first. A file that is not
// a case is left out.
func Load(env string) []Case {
	files, _ := filepath.Glob(filepath.Join(env, Dir, "*.json"))
	var out []Case
	for _, p := range files {
		id := strings.TrimSuffix(filepath.Base(p), ".json")
		if st, err := os.Lstat(p); err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 || !ValidID(id) {
			continue
		}
		b, err := os.ReadFile(p)
		var c Case
		if err != nil || json.Unmarshal(b, &c) != nil || c.ID != id || !hostRe.MatchString(c.Host) || c.Opened.IsZero() {
			continue
		}
		// The file is in a folder other programs can write: its text is shown
		// to a person, so it is cleaned again on the way in.
		for i := range c.Signs {
			c.Signs[i] = clean(c.Signs[i], 200)
		}
		for i := range c.Seen {
			c.Seen[i].What, c.Seen[i].Detail, c.Seen[i].Action = clean(c.Seen[i].What, 200), clean(c.Seen[i].Detail, 300), clean(c.Seen[i].Action, 200)
		}
		for i := range c.Done {
			c.Done[i].Note = clean(c.Done[i].Note, 300)
			if c.Done[i].By != "whitehat" {
				c.Done[i].By = "you"
			}
		}
		c.Note, c.Source = clean(c.Note, 300), clean(c.Source, 20)
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Opened.Before(out[j].Opened) })
	return out
}

// Find returns the case with this name.
func Find(env, id string) (*Case, error) {
	if !ValidID(id) {
		return nil, fmt.Errorf("%q is not the name of a case; list them with -list", id)
	}
	for _, c := range Load(env) {
		if c.ID == id {
			return &c, nil
		}
	}
	return nil, fmt.Errorf("there is no case %s in %s", id, filepath.Join(env, Dir))
}

// Wanted reports whether a new case should be opened for a host, given the
// signs seen now and the time of the newest alert of the live watch that says
// "likely attack" (zero: none).
//
//   - an open case for the host: no, that one is followed;
//   - no case yet: yes;
//   - a closed one: only for something it did not cover, which is a sign it
//     did not list or an alert after it was closed. The owner closed it
//     knowing the signs it lists, so the same signs do not open it again.
func Wanted(cases []Case, host string, signs []string, alert time.Time) bool {
	var last *Case
	for i := range cases {
		if cases[i].Host == host {
			last = &cases[i]
		}
	}
	switch {
	case last == nil:
		return true
	case last.Open():
		return false
	case alert.After(last.Closed):
		return true
	}
	known := map[string]bool{}
	for _, c := range cases {
		if c.Host == host {
			for _, s := range c.Signs {
				known[s] = true
			}
		}
	}
	for _, s := range signs {
		if !known[clean(s, 200)] {
			return true
		}
	}
	return false
}

// Times lists when each case was opened, for "whitehat trim", which keeps
// what is dated near one.
func Times(env string) []time.Time {
	var out []time.Time
	for _, c := range Load(env) {
		out = append(out, c.Opened)
	}
	return out
}

// Text is the case for a terminal. env is the folder as the owner types it.
func (c *Case) Text(root, env string) string {
	const stamp = "2006-01-02 15:04 UTC"
	var b strings.Builder
	state := "open"
	if !c.Open() {
		state = "closed " + c.Closed.UTC().Format(stamp)
	}
	fmt.Fprintf(&b, "Case %s on %s (%s)\n", c.ID, c.Host, state)
	from := map[string]string{"assessment": "an assessment found the signs", "watch": "the live watch saw the signs", "you": "you opened it"}[c.Source]
	if from == "" {
		from = "opened"
	}
	fmt.Fprintf(&b, "Opened %s: %s.\n", c.Opened.UTC().Format(stamp), from)
	if len(c.Signs) > 0 {
		b.WriteString("\nThe signs:\n")
		for _, s := range c.Signs {
			b.WriteString("  - " + s + "\n")
		}
	}
	if len(c.Seen) > 0 {
		b.WriteString("\nWhat the live watch recorded (the details come from the host):\n")
		for _, s := range c.Seen {
			fmt.Fprintf(&b, "  %s  %s", s.At.UTC().Format(stamp), s.What)
			if s.Detail != "" {
				b.WriteString(" (" + s.Detail + ")")
			}
			if s.Action != "" {
				b.WriteString(" -> " + s.Action)
			}
			b.WriteString("\n")
		}
	}
	if len(c.Keys) > 0 {
		b.WriteString("\nThe findings: " + strings.Join(c.Keys, ", ") + "\n")
	}
	b.WriteString("\nThe steps:\n")
	for i, s := range Steps {
		mark := "[ ]"
		var d *Done
		for j := range c.Done {
			if c.Done[j].Step == s.ID {
				d, mark = &c.Done[j], "[x]"
			}
		}
		fmt.Fprintf(&b, "  %s %d. %s (%s)\n", mark, i+1, c.Words(s.Text, env), s.ID)
		switch {
		case d != nil:
			fmt.Fprintf(&b, "        marked by %s, %s", d.By, d.At.UTC().Format(stamp))
			if d.Note != "" {
				b.WriteString(": " + d.Note)
			}
			b.WriteString("\n")
		case c.Open() && s.How != "":
			b.WriteString("        " + c.Words(s.How, env) + "\n")
		}
	}
	if len(c.Evidence) > 0 {
		b.WriteString("\nThe evidence, as it was when the case was opened:\n")
		v := c.Verify(root)
		for i, e := range c.Evidence {
			fmt.Fprintf(&b, "  %-9s %s  sha256 %s\n", v[i], e.Path, e.SHA256)
		}
	}
	switch {
	case !c.Open():
		b.WriteString("\nHow it ended, in your words: " + c.Note + "\n")
	default:
		if c.Note != "" {
			b.WriteString("\nYour note: " + c.Note + "\n")
		}
		fmt.Fprintf(&b, "\nMark a step you did:  whitehat case -env %s -done %s -step <name>\nClose the case:       whitehat case -env %s -close %s -note \"how it ended\"\n", env, c.ID, env, c.ID)
	}
	return b.String()
}
