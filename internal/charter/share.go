package charter

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	"whitehat/internal/safefile"
	"whitehat/internal/seal"
)

// ChangesLog is the file, next to the charter, that records each time
// whitehat changed one of the charter's switch rows.
const ChangesLog = "charter-changes.log"

var (
	shareRowRe  = regexp.MustCompile(`(?i)^\s*\|\s*share_decisions\s*\|`)
	notifyRowRe = regexp.MustCompile(`(?i)^\s*\|\s*notifications\s*\|`)
	alsoRowRe   = regexp.MustCompile(`(?i)^\s*\|\s*auto_actions_also\s*\|`)
	updateRowRe = regexp.MustCompile(`(?i)^\s*\|\s*self_update\s*\|`)
	ruleRowRe   = regexp.MustCompile(`(?i)^\s*\|\s*([a-z_]+)\s*\|`)
)

// whitehat writes a charter in five places only: SetShareDecisions,
// SetNotifications, SetAutoAlso and SetSelfUpdate each write one row, and
// SetOwnRules (own.go) the rows of what whitehat may do by itself on the
// computer it runs on, each to one of two fixed values. They
// exist so the owner can press a switch instead of editing a table, and each
// is reached only by the owner's own press on the Settings page, the owner's
// own answer to the setup program or the owner's own command. Nothing a
// model, a finding, a feed or a schedule says reaches any of them.
//
// The first two are about what leaves this computer in a fixed, narrow form.
// The other two are about what whitehat may do by itself, and are held
// tighter: on a sealed charter they need the seal's passphrase, with which
// the charter is sealed again. SetAutoAlso touches what whitehat may do to a
// computer: it takes names from the fixed list AlsoAllowed and nothing else,
// and works only while the owner's own row auto_actions already says "safe",
// a row it never writes. SetSelfUpdate touches whitehat's own program files
// only: whether it installs its own newer releases, signed by their owner.
//
// Every other byte of the file stays as it was. The result is parsed again
// before it replaces the file and must differ from the old charter in that
// one rule only; otherwise nothing is written. Each change is added to
// ChangesLog.

// ErrNeedsPassphrase means the charter is sealed and no passphrase was given.
var ErrNeedsPassphrase = errors.New("the charter is sealed, so this change needs the passphrase of the seal")

// AlsoList is AlsoAllowed in the order pages and commands show it, with what
// each name lets whitehat do alone.
var AlsoList = []struct{ ID, What string }{
	{"defender-signatures", "Windows: fetch Microsoft Defender's newest signatures from Microsoft"},
	{"windows-updates", "Windows: install the security updates Windows Update offers"},
	{"program-updates", "Windows: update installed programs through winget"},
	{"choco-updates", "Windows: update the programs Chocolatey installed"},
	{"maker-updates", "Windows: have Tailscale, Docker Desktop and Google Chrome install their makers' newest builds"},
	{"scoop-updates", "Windows: update the programs scoop installed, as you, without administrator rights"},
	{"npm-updates", "Windows: update the programs installed with npm install -g, as you, within the major version each has"},
	{"linux-updates", "Linux: install the security updates the system's package manager offers"},
	{"smb1-off", "Windows: switch the old SMBv1 file-sharing server off"},
	{"guest-off", "Windows: disable the built-in Guest account"},
}

// row is one of the rows whitehat may write.
type row struct {
	key string
	re  *regexp.Regexp
	// get is the rule's value as one word; clear empties it, to compare the
	// rest of two charters.
	get   func(*Rules) string
	clear func(*Rules)
	// check may refuse the change after the charter was read.
	check func(*Rules) error
	// withPass: on a sealed charter the row is written when the seal's
	// passphrase is given, and the charter is sealed again with it.
	withPass bool
}

func word(field func(*Rules) *string) (func(*Rules) string, func(*Rules)) {
	return func(r *Rules) string { return *field(r) }, func(r *Rules) { *field(r) = "" }
}

// SetShareDecisions writes the row share_decisions, to "pool" or "off".
func SetShareDecisions(path string, on bool, now time.Time) error {
	value := "off"
	if on {
		value = "pool"
	}
	get, empty := word(func(r *Rules) *string { return &r.ShareDecisions })
	return setRow(path, row{key: "share_decisions", re: shareRowRe, get: get, clear: empty}, value, "the Settings page", "", now)
}

// SetNotifications writes the row notifications, to "urgent" or "off". by
// says where the owner did it: "the Settings page" or the command.
func SetNotifications(path string, on bool, by string, now time.Time) error {
	value := "off"
	if on {
		value = "urgent"
	}
	get, empty := word(func(r *Rules) *string { return &r.Notifications })
	return setRow(path, row{key: "notifications", re: notifyRowRe, get: get, clear: empty}, value, by, "", now)
}

func alsoWord(names []string) string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" && n != "none" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return "none"
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// SetAutoAlso writes the row auto_actions_also: the names, from AlsoAllowed,
// of what whitehat may do alone beyond its safe list. No names takes them all
// away. by says where the owner did it. pass is the passphrase of the seal,
// needed only when the charter is sealed; it is used to check the owner and
// to seal the changed charter, and is kept nowhere.
func SetAutoAlso(path string, names []string, by, pass string, now time.Time) error {
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" && n != "none" && !AlsoAllowed[n] {
			return fmt.Errorf("%q cannot be added to what whitehat does alone; only the names on its fixed list can", n)
		}
	}
	value := alsoWord(names)
	return setRow(path, row{
		key: "auto_actions_also", re: alsoRowRe,
		get:   func(r *Rules) string { return alsoWord(r.AutoAlso) },
		clear: func(r *Rules) { r.AutoAlso = nil },
		check: func(r *Rules) error {
			// A charter whose row auto_actions does not say safe has no names
			// here at all (Parse refuses it), so this adds to nothing.
			if value != "none" && r.AutoActions != "safe" {
				return fmt.Errorf("whitehat acts alone only when your charter says \"| auto_actions | safe |\"; it says %q. Choose \"Also act by itself\" under Settings, What whitehat does alone, or run: whitehat alone -rules auto_actions=safe. Nothing was changed", r.AutoActions)
			}
			return nil
		},
		withPass: true,
	}, value, by, pass, now)
}

// SetSelfUpdate writes the row self_update, to "alone", "follow" or "off".
// by says where the owner did it; pass is as in SetAutoAlso.
func SetSelfUpdate(path, value, by, pass string, now time.Time) error {
	if value != "alone" && value != "follow" && value != "off" {
		return fmt.Errorf("self_update can be set to alone, follow or off, not to %q", value)
	}
	get, empty := word(func(r *Rules) *string { return &r.SelfUpdate })
	return setRow(path, row{key: "self_update", re: updateRowRe, get: get, clear: empty, withPass: true}, value, by, pass, now)
}

func setRow(path string, rw row, value, by, pass string, now time.Time) error {
	key, dir := rw.key, filepath.Dir(path)
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	before, err := Parse(string(raw))
	if err != nil {
		return fmt.Errorf("the charter has problems, so it was not changed: %v", err)
	}
	was := rw.get(&before.Rules)
	// A row that is not there is written even when its value is what the
	// charter means without it: the owner's answer is then on record, and a
	// question that waits for one is not asked again.
	if was == value && before.Rules.Raw[key] != "" {
		return nil
	}
	// A sealed charter is changed by its owner only: a change to what
	// whitehat may do breaks the seal, whoever wrote it, so that row needs
	// the passphrase, which says the owner is the one pressing. The two
	// opt-in switches are not under the seal and are written as they are.
	sealed := seal.Check(dir)
	rawSum := sha256.Sum256(raw)
	switch {
	case !sealed.Sealed:
	case sealed.CharterSHA != hex.EncodeToString(rawSum[:]):
		// What was read above is not what the seal was checked against.
		return fmt.Errorf("the charter changed while it was being read, so nothing was changed. Try again")
	case sealed.Tripped():
		return fmt.Errorf("the seal on the charter is broken (%s), so nothing was changed. If the change to the charter was yours, seal it again first: whitehat seal -env <folder>", sealed.Why())
	case !rw.withPass:
		// The two opt-in switches are not under the seal (seal.SameButSwitches).
	case pass == "":
		return ErrNeedsPassphrase
	default:
		if err := seal.Verify(dir, pass); err != nil {
			return err
		}
	}
	if rw.check != nil {
		if err := rw.check(&before.Rules); err != nil {
			return err
		}
	}
	lines := strings.Split(string(raw), "\n")
	line := "| " + key + " | " + value + " |"
	at, last := -1, -1
	// A row inside a comment is not a row of the charter, as when it is
	// read: writing over it would change nothing.
	inComment := false
	for i, l := range lines {
		if t := strings.TrimSpace(l); inComment {
			inComment = !strings.Contains(t, "-->")
			continue
		} else if strings.HasPrefix(t, "<!--") {
			inComment = !strings.Contains(t, "-->")
			continue
		}
		if rw.re.MatchString(l) {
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
		lines[at] = line + cr
	case last >= 0:
		if strings.HasSuffix(lines[last], "\r") {
			cr = "\r"
		}
		lines = append(lines[:last+1], append([]string{line + cr}, lines[last+1:]...)...)
	default:
		return fmt.Errorf("the charter has no Rules table to add the row to; add it by hand:\n    %s", line)
	}
	text := strings.Join(lines, "\n")
	after, err := Parse(text)
	if err != nil {
		return fmt.Errorf("the changed charter would not be valid, so nothing was written: %v", err)
	}
	if rw.get(&after.Rules) != value {
		return fmt.Errorf("the row could not be set, so nothing was written; set it by hand:\n    %s", line)
	}
	// Apart from that one rule, the two must be the same charter.
	b, a := *before, *after
	rw.clear(&b.Rules)
	rw.clear(&a.Rules)
	b.Rules.Raw, a.Rules.Raw = without(b.Rules.Raw, key), without(a.Rules.Raw, key)
	if !reflect.DeepEqual(b, a) {
		return fmt.Errorf("changing that row would change something else in the charter, so nothing was written; set it by hand:\n    %s", line)
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if err := safefile.Write(path, []byte(text), st.Mode().Perm()); err != nil {
		return err
	}
	if sealed.Sealed && rw.withPass {
		// The owner's passphrase signs the charter as it now is. If that does
		// not work, the charter goes back to the one that was sealed.
		textSum := sha256.Sum256([]byte(text))
		if _, err := seal.MakeFor(dir, pass, hex.EncodeToString(textSum[:]), after.Rules.Notifications == "urgent", now); err != nil && !seal.Check(dir).Intact() {
			if back := safefile.Write(path, raw, st.Mode().Perm()); back != nil {
				return fmt.Errorf("the changed charter could not be sealed (%v) and could not be put back (%v). Check the row %q and seal again: whitehat seal -env <folder>", err, back, key)
			}
			return fmt.Errorf("the changed charter could not be sealed, so it was put back as it was: %v", err)
		}
	}
	f, err := safefile.Append(filepath.Join(dir, ChangesLog), 0o640)
	if err != nil {
		return nil // the charter is changed; a missing log line does not undo it
	}
	defer f.Close()
	if was == "" {
		was = "(no row)"
	}
	fmt.Fprintf(f, "%s %s: %s -> %s (the owner, from %s)\n", now.UTC().Format(time.RFC3339), key, was, value, by)
	return nil
}

// The two opt-in switches are not under the seal: a charter that differs from
// the sealed one in nothing else is still the owner's. "Nothing else" is
// every byte outside the rows of those two switches, so the wording and the
// layout stay under the seal. The parsed charters are compared as well, so
// that a row of another table that merely begins like one of the two (a host
// by that name) is not let through.
func init() {
	seal.SameButSwitches = func(sealed, now []byte) bool {
		if !bytes.Equal(withoutSwitchRows(sealed), withoutSwitchRows(now)) {
			return false
		}
		a, err1 := Parse(string(sealed))
		b, err2 := Parse(string(now))
		if err1 != nil || err2 != nil {
			return false
		}
		for _, c := range []*Charter{a, b} {
			c.Rules.ShareDecisions, c.Rules.Notifications = "", ""
			c.Rules.Raw = without(without(c.Rules.Raw, "share_decisions"), "notifications")
		}
		return reflect.DeepEqual(a, b)
	}
}

// withoutSwitchRows is a charter's text without the lines of the two opt-in
// switches.
func withoutSwitchRows(text []byte) []byte {
	var out [][]byte
	for _, l := range bytes.Split(text, []byte("\n")) {
		if !shareRowRe.Match(l) && !notifyRowRe.Match(l) {
			out = append(out, l)
		}
	}
	return bytes.Join(out, []byte("\n"))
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
