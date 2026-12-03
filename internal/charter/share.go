package charter

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
)

// ChangesLog is the file, next to the charter, that records each time
// whitehat changed the charter's sharing row.
const ChangesLog = "charter-changes.log"

var (
	shareRowRe = regexp.MustCompile(`(?i)^\s*\|\s*share_decisions\s*\|`)
	ruleRowRe  = regexp.MustCompile(`(?i)^\s*\|\s*([a-z_]+)\s*\|`)
)

// SetShareDecisions is the one place whitehat writes a charter, and it writes
// one row: share_decisions, to "pool" or "off". It exists so the owner can
// switch sharing with a check box on the page; no other rule can be changed
// through it, and nothing a model says reaches it.
//
// Every other byte of the file stays as it was. The result is parsed again
// before it replaces the file and must differ from the old charter in that
// one rule only; otherwise nothing is written. Each change is added to
// ChangesLog.
func SetShareDecisions(path string, on bool, now time.Time) error {
	value := "off"
	if on {
		value = "pool"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	before, err := Parse(string(raw))
	if err != nil {
		return fmt.Errorf("the charter has problems, so it was not changed: %v", err)
	}
	if before.Rules.ShareDecisions == value {
		return nil
	}
	lines := strings.Split(string(raw), "\n")
	row := "| share_decisions | " + value + " |"
	at, last := -1, -1
	for i, l := range lines {
		if shareRowRe.MatchString(l) {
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
	if after.Rules.ShareDecisions != value {
		return fmt.Errorf("the row could not be set, so nothing was written; set it by hand:\n    %s", row)
	}
	// Apart from that one rule, the two must be the same charter.
	b, a := *before, *after
	b.Rules.ShareDecisions, a.Rules.ShareDecisions = "", ""
	b.Rules.Raw, a.Rules.Raw = without(b.Rules.Raw), without(a.Rules.Raw)
	if !reflect.DeepEqual(b, a) {
		return fmt.Errorf("changing that row would change something else in the charter, so nothing was written; set it by hand:\n    %s", row)
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), st.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	f, err := os.OpenFile(filepath.Join(filepath.Dir(path), ChangesLog), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return nil // the charter is changed; a missing log line does not undo it
	}
	defer f.Close()
	fmt.Fprintf(f, "%s share_decisions: %s -> %s (the owner, from the Settings page)\n", now.UTC().Format(time.RFC3339), before.Rules.ShareDecisions, value)
	return nil
}

func without(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if k != "share_decisions" {
			out[k] = v
		}
	}
	return out
}
