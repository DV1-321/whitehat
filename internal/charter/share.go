package charter

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"whitehat/internal/safefile"
	"whitehat/internal/seal"
)

// ChangesLog is the file, next to the charter, that records each time
// whitehat changed one of the charter's two switch rows.
const ChangesLog = "charter-changes.log"

var (
	shareRowRe  = regexp.MustCompile(`(?i)^\s*\|\s*share_decisions\s*\|`)
	notifyRowRe = regexp.MustCompile(`(?i)^\s*\|\s*notifications\s*\|`)
	ruleRowRe   = regexp.MustCompile(`(?i)^\s*\|\s*([a-z_]+)\s*\|`)
)

// whitehat writes a charter in two places only, and each writes one row:
// SetShareDecisions and SetNotifications. Both are switches about what leaves
// this computer in a fixed, narrow form; they exist so the owner can press a
// switch instead of editing a table. No rule that decides what whitehat may
// do to a computer can be changed this way, and nothing a model says reaches
// either function.
//
// Every other byte of the file stays as it was. The result is parsed again
// before it replaces the file and must differ from the old charter in that
// one rule only; otherwise nothing is written. Each change is added to
// ChangesLog.

// SetShareDecisions writes the row share_decisions, to "pool" or "off".
func SetShareDecisions(path string, on bool, now time.Time) error {
	value := "off"
	if on {
		value = "pool"
	}
	return setRow(path, "share_decisions", value, shareRowRe, func(r *Rules) *string { return &r.ShareDecisions }, "the Settings page", now)
}

// SetNotifications writes the row notifications, to "urgent" or "off". by
// says where the owner did it: "the Settings page" or the command.
func SetNotifications(path string, on bool, by string, now time.Time) error {
	value := "off"
	if on {
		value = "urgent"
	}
	return setRow(path, "notifications", value, notifyRowRe, func(r *Rules) *string { return &r.Notifications }, by, now)
}

func setRow(path, key, value string, rowRe *regexp.Regexp, field func(*Rules) *string, by string, now time.Time) error {
	// A sealed charter is changed by its owner only: a row whitehat wrote
	// would break the seal like anybody else's change.
	if seal.Check(filepath.Dir(path)).Sealed {
		return fmt.Errorf("the charter is sealed, so whitehat does not write to it. Set the row %q to %q yourself and seal it again: whitehat seal -env <folder>", key, value)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	before, err := Parse(string(raw))
	if err != nil {
		return fmt.Errorf("the charter has problems, so it was not changed: %v", err)
	}
	was := *field(&before.Rules)
	if was == value {
		return nil
	}
	lines := strings.Split(string(raw), "\n")
	row := "| " + key + " | " + value + " |"
	at, last := -1, -1
	for i, l := range lines {
		if rowRe.MatchString(l) {
			at = i
		}
		if m := ruleRowRe.FindStringSubmatch(l); m != nil && knownRuleKeys[strings.ToLower(m[1])] {
			last = i
		}
	}
	cr := ""
	switch {
	case at >= 0:
		if strings.HasSuffix(lines[at], "\r") {
			cr = "\r"
		}
		lines[at] = row + cr
	case last >= 0:
		if strings.HasSuffix(lines[last], "\r") {
			cr = "\r"
		}
		lines = append(lines[:last+1], append([]string{row + cr}, lines[last+1:]...)...)
	default:
		return fmt.Errorf("the charter has no Rules table to add the row to; add it by hand:\n    %s", row)
	}
	text := strings.Join(lines, "\n")
	after, err := Parse(text)
	if err != nil {
		return fmt.Errorf("the changed charter would not be valid, so nothing was written: %v", err)
	}
	if *field(&after.Rules) != value {
		return fmt.Errorf("the row could not be set, so nothing was written; set it by hand:\n    %s", row)
	}
	// Apart from that one rule, the two must be the same charter.
	b, a := *before, *after
	*field(&b.Rules), *field(&a.Rules) = "", ""
	b.Rules.Raw, a.Rules.Raw = without(b.Rules.Raw, key), without(a.Rules.Raw, key)
	if !reflect.DeepEqual(b, a) {
		return fmt.Errorf("changing that row would change something else in the charter, so nothing was written; set it by hand:\n    %s", row)
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if err := safefile.Write(path, []byte(text), st.Mode().Perm()); err != nil {
		return err
	}
	f, err := safefile.Append(filepath.Join(filepath.Dir(path), ChangesLog), 0o640)
	if err != nil {
		return nil // the charter is changed; a missing log line does not undo it
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s: %s -> %s (the owner, from %s)\n", now.UTC().Format(time.RFC3339), key, was, value, by)
	return nil
}

func without(m map[string]string, key string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if k != key {
			out[k] = v
		}
	}
	return out
}
