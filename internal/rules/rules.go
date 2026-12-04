// Package rules holds checks the owner added to whitehat's own: "raise a
// finding when a row like this is in that table".
//
// whitehat's built-in checks are compiled in. This is the one way a check can
// arrive from outside the program, so it is kept narrow:
//
//   - a check is data, not code: one table of the inventory, a few
//     comparisons on its columns, and the words of the finding. There is no
//     pattern language, no command and no script in it, and it reads only the
//     inventories already collected;
//   - a local model may draft one (internal/llm, "whitehat rules -draft").
//     A draft is a file in rules/drafts and checks nothing;
//   - a draft becomes a check only when the owner approves it by the hash of
//     the exact file they were shown ("whitehat rules -approve"). No model,
//     finding, inventory or scheduled run can approve one;
//   - a check can only add a finding to a report. It changes no host, closes
//     no finding and names no fix;
//   - a finding it raises says that it comes from an added check, who drafted
//     it and when the owner approved it.
package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"whitehat/internal/snapshot"
)

const (
	// Dir is the folder of the environment that keeps the approved checks;
	// drafts wait in its subfolder.
	Dir       = "rules"
	draftsDir = "drafts"
	// MaxRules bounds how many checks, and how many drafts, are read.
	MaxRules = 100
	// MaxShown is how many matching rows a finding lists.
	MaxShown = 12

	maxTitle, maxText, maxValue, maxConds, maxShowCols = 120, 400, 80, 4, 4
)

// Cond is one comparison on one column of a row.
type Cond struct {
	Column string `json:"column"`
	Op     string `json:"op"`
	Value  string `json:"value"`
}

// Rule is one check.
type Rule struct {
	ID       string `json:"id"`
	Title    string `json:"title"`    // the finding's title; the host is put after it
	Why      string `json:"why"`      // why a matching row deserves a look
	Todo     string `json:"todo"`     // what the owner should do about it
	Severity string `json:"severity"` // low, medium or high
	OS       string `json:"os"`       // windows, linux, macos, android or any
	Table    string `json:"table"`
	// When is "any" (a finding when at least one row matches) or "none" (a
	// finding when the table was read and no row matches).
	When  string   `json:"when"`
	Match []Cond   `json:"match"` // all must hold for a row to match
	Show  []string `json:"show,omitempty"`
	// Author is "owner" or "model <name>". From is what a draft was made
	// from: a finding's key, a decision's ID or the owner's own words.
	Author   string    `json:"author"`
	From     string    `json:"from,omitempty"`
	Drafted  time.Time `json:"drafted"`
	Approved time.Time `json:"approved,omitempty"`
}

var (
	idRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,39}$`)
	nameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,39}$`)
	shaRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// Ops is every comparison there is. Text is compared without regard to
	// case; "contains-any" takes up to six alternatives separated by "|";
	// "above" and "below" compare whole numbers.
	Ops       = []string{"equals", "not-equals", "contains", "contains-any", "not-contains", "starts-with", "ends-with", "above", "below"}
	validSev  = map[string]bool{"low": true, "medium": true, "high": true}
	validOS   = map[string]bool{"windows": true, "linux": true, "macos": true, "android": true, "any": true}
	validWhen = map[string]bool{"any": true, "none": true}
)

// ValidID reports whether s can be a check's ID.
func ValidID(s string) bool { return idRe.MatchString(s) }

func validOp(op string) bool {
	for _, o := range Ops {
		if o == op {
			return true
		}
	}
	return false
}

// clean makes a text one line without control characters.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > max {
		r = r[:max]
	}
	return string(r)
}

// Normalize tidies a rule as it arrives (lower-case names, one-line texts)
// and reports what is wrong with it. A rule that fails is never stored.
func (r *Rule) Normalize() error {
	r.ID = strings.ToLower(strings.TrimSpace(r.ID))
	r.Severity, r.OS, r.When = strings.ToLower(strings.TrimSpace(r.Severity)), strings.ToLower(strings.TrimSpace(r.OS)), strings.ToLower(strings.TrimSpace(r.When))
	r.Table = strings.ToLower(strings.TrimSpace(r.Table))
	if r.When == "" {
		r.When = "any"
	}
	if r.OS == "" {
		r.OS = "any"
	}
	r.Title, r.Why, r.Todo = clean(r.Title, maxTitle), clean(r.Why, maxText), clean(r.Todo, maxText)
	r.Author, r.From = clean(r.Author, 80), clean(r.From, 200)
	var bad []string
	no := func(format string, a ...any) { bad = append(bad, fmt.Sprintf(format, a...)) }
	if !idRe.MatchString(r.ID) {
		no("the id must be 3 to 40 lower-case letters, digits and hyphens")
	}
	if len([]rune(r.Title)) < 8 {
		no("the title is missing or too short")
	}
	if len([]rune(r.Why)) < 15 {
		no("\"why\" is missing or too short")
	}
	if len([]rune(r.Todo)) < 10 {
		no("\"todo\" is missing or too short")
	}
	for _, t := range []string{r.Title, r.Why, r.Todo} {
		// The words end up in a report the owner trusts. A link or a command
		// there would be a model's (or a host's) way to send the owner somewhere.
		if l := strings.ToLower(t); strings.Contains(l, "://") || strings.Contains(l, "www.") || strings.ContainsAny(t, "`$<>|") {
			no("the texts may not hold a link, a command or markup")
			break
		}
	}
	if !validSev[r.Severity] {
		no("severity must be low, medium or high")
	}
	if !validOS[r.OS] {
		no("os must be windows, linux, macos, android or any")
	}
	if !validWhen[r.When] {
		no("when must be any or none")
	}
	if !nameRe.MatchString(r.Table) {
		no("the table name is not one an inventory can have")
	}
	if len(r.Match) == 0 || len(r.Match) > maxConds {
		no("a check needs 1 to %d comparisons", maxConds)
	}
	for i := range r.Match {
		c := &r.Match[i]
		c.Column, c.Op = strings.ToLower(strings.TrimSpace(c.Column)), strings.ToLower(strings.TrimSpace(c.Op))
		c.Value = clean(c.Value, maxValue+1)
		switch {
		case !nameRe.MatchString(c.Column):
			no("comparison %d: the column name is not one an inventory can have", i+1)
		case !validOp(c.Op):
			no("comparison %d: the comparison must be one of %s", i+1, strings.Join(Ops, ", "))
		case strings.Contains(strings.ToLower(c.Value), "://") || strings.Contains(strings.ToLower(c.Value), "www.") ||
			strings.ContainsAny(c.Value, "`$<>") || (c.Op != "contains-any" && strings.Contains(c.Value, "|")):
			// The value is shown in the finding too.
			no("comparison %d: the value may not hold a link, a command or markup", i+1)
		case c.Value == "" || len([]rune(c.Value)) > maxValue:
			no("comparison %d: the value must be 1 to %d characters", i+1, maxValue)
		case c.Op == "above" || c.Op == "below":
			if _, err := strconv.ParseInt(c.Value, 10, 64); err != nil {
				no("comparison %d: %s needs a whole number", i+1, c.Op)
			}
		case c.Op == "contains-any":
			alts := strings.Split(c.Value, "|")
			if len(alts) > 6 {
				no("comparison %d: contains-any takes at most six alternatives", i+1)
			}
			for _, a := range alts {
				if len([]rune(strings.TrimSpace(a))) < 2 {
					no("comparison %d: every alternative of contains-any needs at least two characters", i+1)
					break
				}
			}
		case (c.Op == "contains" || c.Op == "not-contains") && len([]rune(c.Value)) < 2:
			no("comparison %d: %s needs at least two characters", i+1, c.Op)
		}
	}
	if len(r.Show) > maxShowCols {
		r.Show = r.Show[:maxShowCols]
	}
	for i, c := range r.Show {
		r.Show[i] = strings.ToLower(strings.TrimSpace(c))
		if !nameRe.MatchString(r.Show[i]) {
			no("\"show\" names a column an inventory cannot have")
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("%s", strings.Join(bad, "; "))
	}
	return nil
}

// holds reports whether one comparison holds for one row.
func (c Cond) holds(row map[string]string) bool {
	v, want := strings.ToLower(strings.TrimSpace(row[c.Column])), strings.ToLower(c.Value)
	switch c.Op {
	case "equals":
		return v == want
	case "not-equals":
		return v != want
	case "contains":
		return strings.Contains(v, want)
	case "contains-any":
		for _, a := range strings.Split(want, "|") {
			if strings.Contains(v, strings.TrimSpace(a)) {
				return true
			}
		}
		return false
	case "not-contains":
		return !strings.Contains(v, want)
	case "starts-with":
		return strings.HasPrefix(v, want)
	case "ends-with":
		return strings.HasSuffix(v, want)
	case "above", "below":
		a, err1 := strconv.ParseInt(v, 10, 64)
		b, err2 := strconv.ParseInt(want, 10, 64)
		if err1 != nil || err2 != nil {
			return false // a cell that is not a number is neither above nor below
		}
		if c.Op == "above" {
			return a > b
		}
		return a < b
	}
	return false
}

// platformOf maps a snapshot's platform to the word a rule uses.
func platformOf(s *snapshot.Snapshot) string {
	if s.Platform == "darwin" {
		return "macos"
	}
	return s.Platform
}

// Hit is what one check found in one snapshot.
type Hit struct {
	Rows  int      // matching rows
	Lines []string // the first of them, as text
}

// Eval runs the check on one snapshot. applies is false when the check is
// not for this kind of host or the snapshot does not hold its table; then
// nothing is known and nothing is raised. raised says whether the check's
// condition is met.
func (r Rule) Eval(s *snapshot.Snapshot) (hit Hit, raised, applies bool) {
	if s == nil || (r.OS != "any" && r.OS != platformOf(s)) || !s.Has(r.Table) {
		return hit, false, false
	}
	for _, row := range s.Rows(r.Table) {
		ok := true
		for _, c := range r.Match {
			if !c.holds(row) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		hit.Rows++
		if len(hit.Lines) < MaxShown {
			hit.Lines = append(hit.Lines, r.line(row))
		}
	}
	if r.When == "none" {
		return hit, hit.Rows == 0, true
	}
	return hit, hit.Rows > 0, true
}

// line renders a matching row: the columns the check shows, or those it
// compares when it names none.
func (r Rule) line(row map[string]string) string {
	cols := r.Show
	if len(cols) == 0 {
		seen := map[string]bool{}
		for _, c := range r.Match {
			if !seen[c.Column] {
				seen[c.Column] = true
				cols = append(cols, c.Column)
			}
		}
	}
	var cells []string
	for _, c := range cols {
		v := []rune(strings.TrimSpace(row[c]))
		if len(v) > 120 {
			v = append(v[:120], '…')
		}
		cells = append(cells, c+"="+string(v))
	}
	return strings.Join(cells, ", ")
}

// Says is the check in one plain sentence, for the owner who approves it and
// for the finding it raises.
func (r Rule) Says() string {
	var parts []string
	for _, c := range r.Match {
		parts = append(parts, fmt.Sprintf("%s %s \"%s\"", c.Column, strings.ReplaceAll(c.Op, "-", " "), c.Value))
	}
	host := "any host"
	if r.OS != "any" {
		host = "a " + r.OS + " host"
	}
	if r.When == "none" {
		return fmt.Sprintf("Raise a %s finding when the table %s of %s has no row where %s.", r.Severity, r.Table, host, strings.Join(parts, " and "))
	}
	return fmt.Sprintf("Raise a %s finding when the table %s of %s has a row where %s.", r.Severity, r.Table, host, strings.Join(parts, " and "))
}

// Origin says where the check came from, for a finding.
func (r Rule) Origin() string {
	s := "This finding comes from a check you added to whitehat (" + r.ID + "), written by " + r.Author
	if !r.Approved.IsZero() {
		s += " and approved by you on " + r.Approved.UTC().Format("2006-01-02")
	}
	return s + ". " + r.Says()
}

func file(env string, draft bool, id string) string {
	if draft {
		return filepath.Join(env, Dir, draftsDir, id+".json")
	}
	return filepath.Join(env, Dir, id+".json")
}

func load(dir string, approved bool) []Rule {
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	sort.Strings(files)
	var out []Rule
	for _, f := range files {
		if len(out) >= MaxRules {
			break
		}
		if st, err := os.Stat(f); err != nil || st.Size() > 64<<10 {
			continue
		}
		b, err := os.ReadFile(f)
		var r Rule
		if err != nil || json.Unmarshal(b, &r) != nil || r.Normalize() != nil {
			continue
		}
		// The name of the file is the check's ID, and only an approved file
		// counts as approved: a draft copied into the folder does not.
		if r.ID+".json" != filepath.Base(f) || approved == r.Approved.IsZero() {
			continue
		}
		out = append(out, r)
	}
	return out
}

// Load returns the approved checks of an environment, by ID.
func Load(env string) []Rule { return load(filepath.Join(env, Dir), true) }

// Drafts returns the drafts that wait for the owner.
func Drafts(env string) []Rule { return load(filepath.Join(env, Dir, draftsDir), false) }

func write(path string, r Rule) (sum string, err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", err
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), os.Rename(tmp, path)
}

// SaveDraft stores a rule as a draft and returns the hash of the file, which
// the owner approves it by. It refuses an ID that is already taken.
func SaveDraft(env string, r Rule, now time.Time) (string, error) {
	r.Approved, r.Drafted = time.Time{}, now.UTC()
	if err := r.Normalize(); err != nil {
		return "", err
	}
	for _, p := range []string{file(env, false, r.ID), file(env, true, r.ID)} {
		if _, err := os.Stat(p); err == nil {
			return "", fmt.Errorf("there is already a check or a draft called %q", r.ID)
		}
	}
	if len(Drafts(env)) >= MaxRules {
		return "", fmt.Errorf("there are already %d drafts; approve or remove some first", MaxRules)
	}
	return write(file(env, true, r.ID), r)
}

// Draft returns one waiting draft and the hash of its file.
func Draft(env, id string) (Rule, string, error) {
	if !idRe.MatchString(id) {
		return Rule{}, "", fmt.Errorf("%q is not a check's ID", id)
	}
	b, err := os.ReadFile(file(env, true, id))
	if err != nil {
		return Rule{}, "", fmt.Errorf("there is no draft called %q", id)
	}
	var r Rule
	if err := json.Unmarshal(b, &r); err != nil {
		return Rule{}, "", fmt.Errorf("the draft %q cannot be read: %v", id, err)
	}
	if err := r.Normalize(); err != nil || r.ID != id || !r.Approved.IsZero() {
		return Rule{}, "", fmt.Errorf("the draft %q is not a valid draft", id)
	}
	h := sha256.Sum256(b)
	return r, hex.EncodeToString(h[:]), nil
}

// Approve turns the draft into a check. sum must be the hash of the draft
// file as the owner was shown it, so that what was read is what counts.
func Approve(env, id, sum string, now time.Time) (Rule, error) {
	r, have, err := Draft(env, id)
	if err != nil {
		return Rule{}, err
	}
	if !shaRe.MatchString(sum) || sum != have {
		return Rule{}, fmt.Errorf("the hash does not match the draft %q as it is now; show it again and read it before approving", id)
	}
	if len(Load(env)) >= MaxRules {
		return Rule{}, fmt.Errorf("there are already %d checks", MaxRules)
	}
	r.Approved = now.UTC()
	if _, err := write(file(env, false, id), r); err != nil {
		return Rule{}, err
	}
	return r, os.Remove(file(env, true, id))
}

// Remove deletes a check or a draft. It reports which it was.
func Remove(env, id string) (string, error) {
	if !idRe.MatchString(id) {
		return "", fmt.Errorf("%q is not a check's ID", id)
	}
	for _, c := range []struct {
		draft bool
		word  string
	}{{false, "check"}, {true, "draft"}} {
		if err := os.Remove(file(env, c.draft, id)); err == nil {
			return c.word, nil
		}
	}
	return "", fmt.Errorf("there is no check or draft called %q", id)
}

// Describe is what the owner reads before approving: the check in words, the
// words it would put in a report, and what it would raise on the inventories
// collected so far.
func Describe(r Rule, snaps map[string]*snapshot.Snapshot) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Check %s, written by %s", r.ID, r.Author)
	if !r.Drafted.IsZero() {
		b.WriteString(" on " + r.Drafted.UTC().Format("2006-01-02"))
	}
	if r.From != "" {
		b.WriteString(", from " + r.From)
	}
	fmt.Fprintf(&b, "\n\n%s\n\nThe finding it would raise:\n  Title: %s\n  Why:   %s\n  To do: %s\n", r.Says(), r.Title, r.Why, r.Todo)
	if len(r.Show) > 0 {
		b.WriteString("  It lists these columns of each matching row: " + strings.Join(r.Show, ", ") + "\n")
	}
	hosts := make([]string, 0, len(snaps))
	for h := range snaps {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	b.WriteString("\nOn the inventories collected so far:\n")
	if len(hosts) == 0 {
		b.WriteString("  (none collected)\n")
	}
	for _, h := range hosts {
		hit, raised, applies := r.Eval(snaps[h])
		switch {
		case !applies:
			fmt.Fprintf(&b, "  %s: does not apply (another kind of host, or its inventory has no table %s)\n", h, r.Table)
		case !raised:
			fmt.Fprintf(&b, "  %s: no finding (%d matching rows)\n", h, hit.Rows)
		default:
			fmt.Fprintf(&b, "  %s: WOULD RAISE A FINDING (%d matching rows)\n", h, hit.Rows)
			for _, l := range hit.Lines {
				b.WriteString("      " + l + "\n")
			}
			if hit.Rows > len(hit.Lines) {
				fmt.Fprintf(&b, "      (%d more)\n", hit.Rows-len(hit.Lines))
			}
		}
	}
	return b.String()
}
