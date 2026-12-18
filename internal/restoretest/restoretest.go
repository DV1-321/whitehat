// Package restoretest is whitehat's weekly sample restore. It leaves a small
// test file where the computer's backup copies from, and a week later looks
// for that file inside the backup and reads it back. That shows that the
// backup can give files back, not only that it ran.
//
//   - Windows, File History: for each account that has File History set up,
//     the file is left in that account's Contacts folder (which Windows'
//     ransomware protection does not guard), and its copy is
//     read from File History's folder on the backup disk.
//   - macOS, Time Machine: the file is left in /Users/Shared, and its copy is
//     read from the newest backup.
//   - Linux and other systems: nothing is built. restic, Borg and Deja Dup
//     need their password to read a backup back, and Timeshift and Snapper
//     keep their copies on the same disk as what they copy.
//
// What keeps it narrow:
//   - it writes one file of its own name (FileName) in one folder for each
//     backup, and never opens a file that is already there for writing:
//     what is at that name is removed first (a link is removed, never
//     followed), and the new file is made only where nothing is;
//   - it checks that the new file landed in that folder and not where a link
//     led, and removes it again when it did not;
//   - it reads at most 4 KiB of any file, plain files only, and follows no
//     link out of the backup's folder;
//   - it runs from whitehat's hourly task with administrator rights, at most
//     once in seven days (Due). The task holds whitehat's lock while it runs.
//
// What a found copy does not prove: that every file can be given back, or
// that the backup would outlive a fire or a theft. It shows that one file,
// left a week before, came back from the backup as it was written.
package restoretest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"whitehat/internal/safefile"
)

const (
	// Table is the inventory table that carries the last test to the
	// owner's other computers.
	Table = "restore_test"
	// Name is the record of the last test, in whitehat's admin folder
	// (internal/admindir).
	Name = "restore-test.json"
	// FileName is the test file's name, the same in every folder.
	FileName = "whitehat restore test.txt"

	// Every is how often the test runs. The hourly task runs it the first
	// hour after this has passed.
	Every = 7 * 24 * time.Hour

	// settle: a backup that began less than this after the file was left
	// may not hold it yet. It also covers a clock change between the two.
	settle = time.Hour

	// readMost is the most of a file that is read.
	readMost = 4 << 10
)

// Kinds of backup.
const (
	FileHistory = "file-history"
	TimeMachine = "time-machine"
)

// Results of a place.
const (
	Found   = "found"   // a copy reads the same as the file that was left
	Missing = "missing" // the backup ran after the file was left, and no copy reads the same
	Waiting = "waiting" // the backup has not run since the file was left
	Skip    = "skip"    // it could not be tried or read; Detail says why
)

// Place is one test file: where it was left, and how its check went.
type Place struct {
	Kind    string `json:"kind"`              // FileHistory or TimeMachine
	Account string `json:"account,omitempty"` // whose folder it was left in ("" for /Users/Shared)
	Path    string `json:"path,omitempty"`    // where the test file was left
	Token   string `json:"token,omitempty"`   // 32 hex characters, new each week
	// Sum is the SHA-256 of what was written, so that a copy is compared
	// with what this file held, whatever the words of a later version.
	Sum      string    `json:"sum,omitempty"`
	Planted  time.Time `json:"planted"`
	Result   string    `json:"result,omitempty"` // Found, Missing, Waiting, Skip; "" until checked
	Detail   string    `json:"detail,omitempty"` // plain words, at most 300 characters, no secrets
	Checked  time.Time `json:"checked"`
	BackupAt time.Time `json:"backup_at"` // the backup that was looked in, when known
}

// Record is how the last test went. Places are the files left this time:
// each has Result "" when it was left, or Skip when it could not be. Last
// are the files of the test before, as this test found them in the backup:
// what the owner wants to know is there.
type Record struct {
	At     time.Time `json:"at"`
	Places []Place   `json:"places"`
	Last   []Place   `json:"last,omitempty"`
	// Problems are what went wrong around the test, in plain words.
	Problems []string `json:"problems,omitempty"`
}

// Target is one backup that can be read back, as the System finds it.
type Target struct {
	Kind    string
	Account string
	Folder  string // where the test file is left
	Backup  string // what the System needs to find the copy, such as File History's folder on the backup disk
	// Home is the account's own folder; the test file must stay inside it
	// (Windows). "" elsewhere.
	Home string
	// Skip says why this backup cannot be tried now; then no file is left.
	Skip string
}

// System is what the test reads and writes on the computer. Each kind of
// system has its own (system_*.go); tests use a fake.
type System interface {
	// Targets lists the backups that can be read back. It only reads.
	Targets(ctx context.Context) ([]Target, error)
	// Plant leaves content as FileName in t.Folder and returns its path.
	Plant(ctx context.Context, t Target, content []byte) (path string, err error)
	// ReadBack returns the copies of the file planted at that path that the
	// backup holds, at most 4 KiB of each, and when the backup that was
	// looked in ran. ErrWaiting (or NotYet) says that it has not run since;
	// any other error says why it cannot be read now.
	ReadBack(ctx context.Context, t Target, planted string, since time.Time) (copies [][]byte, backupAt time.Time, err error)
}

// Options for Run.
type Options struct {
	Dir string // the admin-only folder (internal/admindir)
	Sys System
	Now func() time.Time
	Log io.Writer
}

// ErrNotBuilt: Run without a System; nothing is built for this computer.
var ErrNotBuilt = errors.New("the restore test is not built for this system")

// ErrWaiting is what ReadBack says when the backup has not run since the
// file was left. NotYet says it in other words.
var ErrWaiting = errors.New("the backup has not run since the test file was left")

type notYet struct{ why string }

func (e notYet) Error() string        { return e.why }
func (e notYet) Is(target error) bool { return target == ErrWaiting }

// NotYet is ErrWaiting, with words that say why.
func NotYet(why string) error { return notYet{why} }

var tokenRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// explain is the first part of the test file.
const explain = "whitehat writes this file each week and later reads it back from your backup, to check that the backup can give files back. You can leave it; if you delete it, whitehat writes it again.\n"

// content is the test file with that token.
func content(token string) []byte { return []byte(explain + "token: " + token + "\n") }

func newToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Last returns the record of the last test.
func Last(dir string) (Record, bool) {
	var r Record
	if !readJSON(filepath.Join(dir, Name), &r) || r.At.IsZero() {
		return Record{}, false
	}
	return r, true
}

// Due says whether a test is due: none yet, or the last one is a week old.
// An hour of slack keeps the hourly task from running it an hour late each
// time; a record more than a day ahead of the clock counts as none.
func Due(dir string, now time.Time) bool {
	r, ok := Last(dir)
	if !ok || r.At.After(now.Add(24*time.Hour)) {
		return true
	}
	return now.Sub(r.At) >= Every-time.Hour
}

// Run checks the files of the last test in the backups, then leaves new ones
// and keeps the record. The caller holds whitehat's lock (internal/admindir)
// while it runs.
func Run(ctx context.Context, opt Options) (Record, error) {
	if opt.Sys == nil {
		return Record{}, ErrNotBuilt
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = io.Discard
	}
	rec := Record{At: opt.Now().UTC()}
	last, _ := Last(opt.Dir)
	targets, terr := opt.Sys.Targets(ctx)
	if terr != nil {
		rec.Problems = append(rec.Problems, "the backups could not be listed: "+clean(terr))
	}
	// The check comes first: leaving the new file removes the old one.
	for _, p := range last.Places {
		if left(p) {
			rec.Last = append(rec.Last, check(ctx, opt, p, targets, terr))
		}
	}
	if terr == nil {
		seen := map[string]bool{}
		for _, t := range targets {
			k := key(t.Kind, t.Account)
			if !validKind(t.Kind) || seen[k] {
				continue
			}
			seen[k] = true
			rec.Places = append(rec.Places, plant(ctx, opt, t))
		}
	}
	report(opt.Log, rec)
	return rec, writeJSON(filepath.Join(opt.Dir, Name), rec)
}

// report writes one line for each file checked or left, and the problems.
func report(w io.Writer, rec Record) {
	for _, p := range rec.Last {
		fmt.Fprintf(w, "%-12s %-16s %-8s %s\n", p.Kind, who(p.Account), p.Result, p.Detail)
	}
	for _, p := range rec.Places {
		if p.Result == Skip {
			fmt.Fprintf(w, "%-12s %-16s not left: %s\n", p.Kind, who(p.Account), p.Detail)
		} else {
			fmt.Fprintf(w, "%-12s %-16s left %s\n", p.Kind, who(p.Account), p.Path)
		}
	}
	for _, pr := range rec.Problems {
		fmt.Fprintln(w, pr)
	}
}

// left says whether p is a file that was left, and so can be checked.
func left(p Place) bool {
	return validKind(p.Kind) && tokenRe.MatchString(p.Token) && p.Path != "" && !p.Planted.IsZero() && p.Result == ""
}

func validKind(k string) bool { return k == FileHistory || k == TimeMachine }

func key(kind, account string) string { return kind + "\x00" + strings.ToLower(account) }

// check looks for the copy of one file the last test left.
func check(ctx context.Context, opt Options, p Place, targets []Target, terr error) Place {
	p.Result, p.Detail, p.BackupAt = "", "", time.Time{}
	p.Checked = opt.Now().UTC()
	if terr != nil {
		p.Result, p.Detail = Skip, "the backups could not be listed: "+clean(terr)
		return p
	}
	var t Target
	found := false
	for _, x := range targets {
		if key(x.Kind, x.Account) == key(p.Kind, p.Account) {
			t, found = x, true
			break
		}
	}
	switch {
	case !found:
		p.Result, p.Detail = Skip, clip(kindName(p.Kind)+" is no longer set up"+forAccount(p.Account))
		return p
	case t.Skip != "":
		p.Result, p.Detail = Skip, clip(t.Skip)
		return p
	}
	copies, at, err := opt.Sys.ReadBack(ctx, t, p.Path, p.Planted)
	if !at.IsZero() {
		p.BackupAt = at.UTC()
	}
	name, planted := kindName(p.Kind), day(p.Planted)
	switch {
	case errors.Is(err, ErrWaiting):
		p.Result, p.Detail = Waiting, clean(err)
	case err != nil:
		p.Result, p.Detail = Skip, clean(err)
	case matches(copies, p):
		p.Result = Found
		p.Detail = name + " gave back the test file left on " + planted
		if !at.IsZero() {
			p.Detail += ", from its backup of " + day(at)
		}
	case at.IsZero():
		p.Result, p.Detail = Waiting, "whitehat could not tell when "+name+" last ran, and it has no copy of the test file left on "+planted
	case !at.After(p.Planted):
		p.Result, p.Detail = Waiting, name+" has not run since the test file was left on "+planted+"; it last ran on "+day(at)
	case at.Before(p.Planted.Add(settle)):
		p.Result, p.Detail = Waiting, name+" last ran on "+day(at)+", within an hour of when the test file was left, so it may not hold it yet"
	default:
		p.Result = Missing
		p.Detail = name + " ran on " + day(at) + ", after the test file was left on " + planted + ", and has no copy of it that reads the same"
	}
	p.Detail = clip(p.Detail)
	return p
}

// matches says whether a copy reads the same as what was left. No more than
// 4 KiB of a copy counts, whatever the System gave.
func matches(copies [][]byte, p Place) bool {
	want := p.Sum
	if want == "" {
		want = sum(content(p.Token))
	}
	for _, c := range copies {
		if len(c) > readMost {
			c = c[:readMost]
		}
		if sum(c) == want {
			return true
		}
	}
	return false
}

// plant leaves a new test file for one backup.
func plant(ctx context.Context, opt Options, t Target) Place {
	p := Place{Kind: t.Kind, Account: clipName(t.Account)}
	if t.Skip != "" {
		p.Result, p.Detail, p.Checked = Skip, clip(t.Skip), opt.Now().UTC()
		return p
	}
	tok, err := newToken()
	if err != nil {
		p.Result, p.Detail, p.Checked = Skip, "no random token could be made: "+clean(err), opt.Now().UTC()
		return p
	}
	c := content(tok)
	path, err := opt.Sys.Plant(ctx, t, c)
	if err != nil {
		p.Result, p.Detail, p.Checked = Skip, clip("whitehat could not leave its test file: "+clean(err)), opt.Now().UTC()
		return p
	}
	p.Path, p.Token, p.Sum, p.Planted = path, tok, sum(c), opt.Now().UTC()
	return p
}

func kindName(k string) string {
	if k == TimeMachine {
		return "Time Machine"
	}
	return "File History"
}

func forAccount(a string) string {
	if a == "" {
		return ""
	}
	return " for " + a
}

func who(a string) string {
	if a == "" {
		return "-"
	}
	return a
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

// Rows are the inventory table: one row for each file of the last test as
// it was found ("checked"), one for each file left this time ("left"), one
// for each problem, and a "none" row when there was no backup to test.
func Rows(dir string) []map[string]string {
	r, ok := Last(dir)
	if !ok {
		return nil
	}
	at := r.At.UTC().Format(time.RFC3339)
	out := []map[string]string{}
	for _, p := range r.Last {
		out = append(out, row("checked", at, p))
	}
	for _, p := range r.Places {
		out = append(out, row("left", at, p))
	}
	for _, pr := range r.Problems {
		out = append(out, map[string]string{"kind": "problem", "at": at, "detail": clip(pr)})
	}
	if len(out) == 0 {
		out = append(out, map[string]string{"kind": "none", "at": at})
	}
	return out
}

func row(kind, at string, p Place) map[string]string {
	return map[string]string{"kind": kind, "at": at, "backup": p.Kind, "account": clipName(p.Account), "path": clip(p.Path),
		"result": p.Result, "detail": clip(p.Detail), "planted": stamp(p.Planted), "checked": stamp(p.Checked), "backup_at": stamp(p.BackupAt)}
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// FromRows reads the table back. Tokens are not in it.
func FromRows(rows []map[string]string) (Record, bool) {
	var r Record
	for _, x := range rows {
		at, err := time.Parse(time.RFC3339, x["at"])
		if err != nil {
			continue
		}
		p, ok := fromRow(x)
		switch {
		case x["kind"] == "checked" && ok && p.Result != "":
			r.Last = append(r.Last, p)
		case x["kind"] == "left" && ok && (p.Result == "" || p.Result == Skip):
			r.Places = append(r.Places, p)
		case x["kind"] == "problem":
			r.Problems = append(r.Problems, clip(x["detail"]))
		case x["kind"] == "none":
		default:
			continue
		}
		r.At = at
	}
	return r, !r.At.IsZero()
}

// fromRow reads the place of a "checked" or "left" row.
func fromRow(x map[string]string) (Place, bool) {
	switch x["result"] {
	case "", Found, Missing, Waiting, Skip:
	default:
		return Place{}, false
	}
	if !validKind(x["backup"]) {
		return Place{}, false
	}
	t := func(k string) time.Time {
		v, _ := time.Parse(time.RFC3339, x[k])
		return v
	}
	return Place{Kind: x["backup"], Account: clipName(x["account"]), Path: clip(x["path"]), Result: x["result"],
		Detail: clip(x["detail"]), Planted: t("planted"), Checked: t("checked"), BackupAt: t("backup_at")}, true
}

// clip makes s plain one-line text of at most 300 bytes: characters that are
// not shown, or that turn text around, become spaces.
func clip(s string) string { return cut(plain(s), 300) }

func clipName(s string) string { return cut(plain(s), 100) }

func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
}

// cut shortens s to at most n bytes, at the end of a character.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func clean(err error) string { return clip(strings.TrimSpace(err.Error())) }

func readJSON(path string, v any) bool {
	st, err := os.Stat(path)
	if err != nil || st.Size() > 256<<10 {
		return false
	}
	b, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(b, v) == nil
}

func writeJSON(path string, v any) error {
	b, _ := json.MarshalIndent(v, "", "  ")
	return safefile.Write(path, append(b, '\n'), 0o644)
}
