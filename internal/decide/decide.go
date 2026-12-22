// Package decide keeps what the owner decided about findings: "I expect
// this" or "I do not expect this", with a few words of why. It is whitehat's
// memory of the person's own judgement.
//
//   - A decision is written only when the person gives one, on the page or
//     with "whitehat decisions". No model writes here.
//   - A decision changes nothing on any computer. "I expect this", given at
//     this computer, takes the finding out of the open ones and out of the
//     score for as long as the finding is about the same things (Covers); it
//     is then listed apart, with the answer. Any other answer leaves the
//     finding open. What the person expects for good belongs in the charter.
//   - A decision is shown on the finding, handed to a model that investigates
//     the same host later (as data, with a line saying whether the evidence
//     is still the same), and can be exported as examples for training a
//     model.
//   - A decision keeps the lookups a model made for that finding, so it holds
//     rows of the host's inventory. It is kept until the person forgets it
//     ("whitehat decisions -forget"); the dated logs' trimming leaves it alone.
package decide

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"whitehat/internal/safefile"
)

const (
	// Dir is the folder of the environment that keeps the decisions.
	Dir  = "decisions"
	file = "decisions.jsonl"
	// MaxNote is how long the person's own words may be.
	MaxNote = 300
)

// Step is one lookup a model made, as the decision keeps it.
type Step struct {
	Lookup string `json:"lookup"`
	Arg    string `json:"arg,omitempty"`
	Result string `json:"result"`
}

// Opinion is what one model said about the finding before the person decided.
type Opinion struct {
	Model   string `json:"model"`
	Verdict string `json:"verdict"`
	Why     string `json:"why,omitempty"`
	Steps   []Step `json:"lookups,omitempty"`
}

// Decision is one answer the owner gave about one finding.
type Decision struct {
	ID       string    `json:"id"`
	At       time.Time `json:"at"`
	Key      string    `json:"finding"`
	Title    string    `json:"title"`
	Host     string    `json:"host"`
	Severity string    `json:"severity"`
	Category string    `json:"category,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	Evidence []string  `json:"evidence,omitempty"`
	// Substance is what the finding was about when the answer was given (see
	// Substance and Covers).
	Substance []string `json:"substance,omitempty"`
	Verdict   string   `json:"verdict"` // expected or unexpected
	Note      string   `json:"note,omitempty"`
	// Asked is the question whitehat had put to the owner about this finding
	// when the answer came, if it had put one (see internal/brief).
	Asked string `json:"asked,omitempty"`
	// Via says where the answer was given when that was not this computer:
	// "phone view" (see internal/view). Empty: the page here or the command.
	Via string `json:"via,omitempty"`
	// Standing: the owner said "always expect this here" (see Stands). Only
	// an "expected" answer given at this computer can be standing.
	Standing bool      `json:"standing,omitempty"`
	Opinions []Opinion `json:"opinions,omitempty"`
	// Pending: an "I expect this" that waits for the owner's confirmation and
	// sets nothing aside until then (see ledger.go). It is not stored.
	Pending bool `json:"-"`
}

// Several is how many times in a row the owner must have answered "I expect
// this" about one finding before whitehat offers to stop asking about it.
const Several = 2

// Repeats counts the owner's answers "I expect this" about one finding of
// one host, given at this computer, since they last said anything else about
// it. An answer given on another device is not counted.
func Repeats(ds []Decision, key, host string) int {
	n := 0
	for i := len(ds) - 1; i >= 0; i-- {
		d := ds[i]
		if d.Key != key || d.Host != host || d.Via != "" || d.Pending {
			continue
		}
		if d.Verdict != "expected" {
			break
		}
		n++
	}
	return n
}

// Alike is how many times in a row the owner must have answered "I expect
// this" about one finding before whitehat, where the charter says
// auto_answers: alike, sets it aside by itself when it shows something more.
const Alike = 3

// NoWorse reports whether d is an "I expect this", given and confirmed at
// this computer, about a finding that is now no more severe than it was then
// and is not critical.
func (d Decision) NoWorse(severity string) bool {
	was, ok1 := severities[d.Severity]
	is, ok2 := severities[severity]
	return !d.Pending && d.Verdict == "expected" && d.Via == "" && ok1 && ok2 && is >= was && severity != "critical"
}

// Stands reports whether d is a standing answer that speaks for the finding
// at this severity: "always expect this here" covers the finding whatever it
// lists, for as long as it is no more severe than when the owner said so. It
// never speaks for a critical finding. What else it never speaks for (a sign
// of compromise) is the caller's to check.
func (d Decision) Stands(severity string) bool {
	was, ok1 := severities[d.Severity]
	is, ok2 := severities[severity]
	return d.Standing && !d.Pending && d.Verdict == "expected" && d.Via == "" && ok1 && ok2 && is >= was && severity != "critical"
}

var idRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// ValidVerdict reports whether v is one of the two answers.
func ValidVerdict(v string) bool { return v == "expected" || v == "unexpected" }

// CleanNote makes the person's words one line of at most MaxNote characters.
func CleanNote(s string) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > MaxNote {
		r = r[:MaxNote]
	}
	return string(r)
}

// Add writes one decision to the environment and returns it as stored.
func Add(env string, d Decision, now time.Time) (*Decision, error) {
	if !ValidVerdict(d.Verdict) {
		return nil, fmt.Errorf("a decision is \"expected\" or \"unexpected\", not %q", d.Verdict)
	}
	if d.Key == "" || d.Host == "" {
		return nil, fmt.Errorf("a decision needs a finding")
	}
	if d.Standing && (d.Verdict != "expected" || d.Via != "" || d.Severity == "critical") {
		return nil, fmt.Errorf("only \"I expect this\", given at this computer about a finding that is not critical, can be kept for good")
	}
	nb := make([]byte, 8)
	if _, err := rand.Read(nb); err != nil {
		return nil, err
	}
	d.ID, d.At, d.Note = hex.EncodeToString(nb), now.UTC(), CleanNote(d.Note)
	line, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(env, Dir)
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, file)
	if own := ledger(env); own != "" && needsConfirming(d) {
		// Given with administrator rights, it is confirmed as it is given.
		if elevated() {
			return &d, Confirm(env, []Decision{d})
		}
		d.Pending = true
	}
	return &d, inTurn(env, func() error {
		f, err := safefile.Append(path, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	})
}

// Latest returns the newest decision about the finding with that key, or nil.
func Latest(ds []Decision, key string) *Decision {
	for i := len(ds) - 1; i >= 0; i-- {
		if ds[i].Key == key {
			return &ds[i]
		}
	}
	return nil
}

// SameEvidence reports whether two findings rest on the same evidence, in
// any order. A decision speaks only for the evidence it was given on.
func SameEvidence(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	n := map[string]int{}
	for _, s := range a {
		n[s]++
	}
	for _, s := range b {
		n[s]--
		if n[s] < 0 {
			return false
		}
	}
	return true
}

// Substance returns what an answer about a finding speaks for: the finding's
// own list of the things it is about when it has one, otherwise one line that
// stands for its title and detail word for word.
func Substance(substance []string, title, detail string) []string {
	if len(substance) > 0 {
		return substance
	}
	sum := sha256.Sum256([]byte(words(title) + "\n" + words(detail)))
	return []string{"text:" + hex.EncodeToString(sum[:16])}
}

func words(s string) string { return strings.Join(strings.Fields(s), " ") }

// severities, most severe first.
var severities = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

// Covers reports whether the answer d still speaks for a finding as it is
// now: the finding is no more severe than when the answer was given, and
// everything it is about was already in front of the owner then. Fewer things
// than then are covered; one more is not. An answer kept by an older version
// has no list of its own and is read from the detail it was given on.
func (d Decision) Covers(severity string, substance []string, title, detail string) bool {
	was, ok1 := severities[d.Severity]
	is, ok2 := severities[severity]
	if d.Severity != "" && (!ok1 || !ok2 || is < was) {
		return false
	}
	if legacy, ok := d.legacyLines(); ok && len(substance) > 0 {
		for _, s := range substance {
			if s == "" || !legacy(s) {
				return false
			}
		}
		return true
	}
	if len(d.Substance) > 0 {
		had := map[string]bool{}
		for _, s := range d.Substance {
			had[s] = true
			// Libraries built into programs were listed one line per library
			// ("libexpat inside A, B") before they were listed one line per
			// library in each program ("libexpat inside A").
			if strings.HasPrefix(d.Key, "built/") && strings.HasSuffix(d.Key, "/modules") {
				if lib, in, ok := strings.Cut(s, " inside "); ok {
					for _, p := range strings.Split(in, ", ") {
						had[lib+" inside "+p] = true
					}
				}
			}
		}
		for _, s := range Substance(substance, title, detail) {
			if !had[s] {
				return false
			}
		}
		return true
	}
	if len(substance) == 0 {
		return words(d.Title) == words(title) && words(d.Detail) == words(detail)
	}
	for _, s := range substance {
		if s == "" || !strings.Contains(d.Detail, s) {
			return false
		}
	}
	return true
}

// legacyLines reads an answer given before a finding listed its own things,
// for the findings whose detail lists one thing per line and that list their
// things now. Such an answer was kept with only a fingerprint of the words,
// which any new wording changes; what it was given on is still in its detail,
// one "- " line per thing. ok is false for every other answer, which keeps
// its own reading.
func (d Decision) legacyLines() (has func(string) bool, ok bool) {
	if len(d.Substance) != 1 || !strings.HasPrefix(d.Substance[0], "text:") {
		return nil, false
	}
	switch {
	case d.Key == "network/unlisted-devices":
		// "- 192.168.1.1 (hardware address 34:98:b5:da:43:43), seen by ..."
		return func(s string) bool { return strings.Contains(d.Detail, "- "+s) }, true
	}
	return nil, false
}

// Forget removes the decision with that ID. It reports whether there was one.
func Forget(env, id string) (was bool, err error) {
	if !idRe.MatchString(id) {
		return false, fmt.Errorf("%q is not a decision's ID", id)
	}
	if _, serr := os.Stat(filepath.Join(env, Dir)); serr != nil {
		return forgetNow(env, id) // nothing was ever answered here: no folder to make for it
	}
	err = inTurn(env, func() error {
		was, err = forgetNow(env, id)
		return err
	})
	return was, err
}

// forgetNow is Forget, by the one whitehat whose turn it is.
func forgetNow(env, id string) (bool, error) {
	inLedger := false
	for _, d := range confirmed(env) {
		if d.ID == id {
			inLedger = true
		}
	}
	ds, err := readFile(filepath.Join(env, Dir, file))
	if err != nil {
		return false, err
	}
	var buf bytes.Buffer
	found := false
	for _, d := range ds {
		if d.ID == id {
			found = true
			continue
		}
		line, _ := json.Marshal(d)
		buf.Write(append(line, '\n'))
	}
	if !found && !inLedger {
		if path := ledger(env); path != "" {
			if f, err := os.Open(path); os.IsPermission(err) {
				return false, fmt.Errorf("the answers you confirmed are kept in %s, which this account cannot read, so whitehat cannot tell whether %s is one of them; run this again with administrator rights", path, id)
			} else if err == nil {
				f.Close()
			}
		}
		return false, nil
	}
	// The ID is noted as taken back in any case: a confirmed copy of the
	// answer is then left out too, also one this account could not read.
	if err := forget(env, id); err != nil {
		return false, err
	}
	if !found {
		return true, nil
	}
	path := filepath.Join(env, Dir, file)
	return true, safefile.Write(path, buf.Bytes(), 0o600)
}

// exportSystem is the instruction each exported example begins with.
const exportSystem = "You investigate one security finding for the owner of a small computer network. " +
	"You are given the finding and what was looked up in the host's inventory. " +
	`Reply with one JSON object: {"verdict": "expected" or "suspicious", "why": "<short reason>"}.`

// Example is one decision in the form a model is trained and scored on: the
// finding and what was looked up go in, the owner's answer comes out.
type Example struct {
	ID      string // the decision's
	Key     string // the finding's
	System  string
	User    string
	Verdict string // expected or suspicious: the owner's answer
	Why     string
}

// answerLookup is the lookup that shows a model the owner's earlier
// decisions. Its result can hold the very answer an example asks for, so an
// example leaves it out.
const answerLookup = "owner-decisions"

// Examples turns the decisions that have a model's lookups with them into
// examples, newest first. Where the same finding was decided more than once
// on the same evidence, only the newest answer counts.
func Examples(ds []Decision) []Example {
	var out []Example
	seen := map[string]bool{}
	for i := len(ds) - 1; i >= 0; i-- {
		d := ds[i]
		var steps []Step
		for _, o := range d.Opinions {
			var kept []Step
			for _, s := range o.Steps {
				if s.Lookup != answerLookup {
					kept = append(kept, s)
				}
			}
			if len(kept) > len(steps) {
				steps = kept
			}
		}
		id := d.Key + "\x00" + strings.Join(d.Evidence, "\x00")
		if len(steps) == 0 || seen[id] {
			continue
		}
		seen[id] = true
		var in strings.Builder
		fmt.Fprintf(&in, "FINDING\nHost: %s\nSeverity: %s\nCategory: %s\nTitle: %s\nDetail: %s\n", d.Host, d.Severity, d.Category, d.Title, d.Detail)
		for j, s := range steps {
			fmt.Fprintf(&in, "\nLOOKUP %d: %s %s\n%s", j+1, s.Lookup, s.Arg, s.Result)
		}
		e := Example{ID: d.ID, Key: d.Key, System: exportSystem, User: in.String(), Verdict: "expected", Why: d.Note}
		if d.Verdict == "unexpected" {
			e.Verdict = "suspicious"
		}
		if e.Why == "" {
			e.Why = "The owner of the network decided this."
		}
		out = append(out, e)
	}
	return out
}

// Parts of the examples: a model is trained on one and scored on the other,
// so a score says something about findings the model has not seen.
const (
	PartAll   = "all"
	PartTrain = "train"
	PartTest  = "test"
)

// ValidPart reports whether p names a part.
func ValidPart(p string) bool { return p == PartAll || p == PartTrain || p == PartTest }

// PartOf says which part an example belongs to: about one finding in five is
// kept for scoring. It goes by the finding, not the decision, so two answers
// about the same finding never land on both sides.
func PartOf(e Example) string {
	h := fnv.New32a()
	h.Write([]byte(e.Key))
	if h.Sum32()%5 == 0 {
		return PartTest
	}
	return PartTrain
}

// Pick keeps the examples of one part.
func Pick(ex []Example, part string) []Example {
	if part == PartAll || part == "" {
		return ex
	}
	var out []Example
	for _, e := range ex {
		if PartOf(e) == part {
			out = append(out, e)
		}
	}
	return out
}

// Export writes the examples of one part as JSON lines in the chat form that
// fine-tuning tools read. It returns how many it wrote.
func Export(ds []Decision, part string, w io.Writer) (int, error) {
	type msg struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	n := 0
	for _, e := range Pick(Examples(ds), part) {
		out, _ := json.Marshal(map[string]string{"verdict": e.Verdict, "why": e.Why})
		line, err := json.Marshal(map[string]any{"messages": []msg{
			{"system", e.System}, {"user", e.User}, {"assistant", string(out)}}})
		if err != nil {
			return n, err
		}
		if _, err := w.Write(append(line, '\n')); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
