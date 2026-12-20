// Package alarmtest is whitehat's weekly alarm test (charter rule
// live_drill: weekly). It checks, on the computer it runs on, that the three
// links an attack would need to set off still work:
//
//   - the antivirus: whitehat leaves the antivirus test file, a harmless file
//     nearly every antivirus is built to catch, in its own folder and watches
//     it go; not where the antivirus on is one whose makers chose not to;
//   - the live watch: it adds a switched-off account that nobody can sign in
//     with, named wh-test- and six random characters, waits for the live
//     watch to see it, and removes it;
//   - the phone: it sends the owner a test message with a random code and asks
//     the phone service once whether it holds that code (internal/notify).
//
// What keeps it narrow:
//   - it makes nothing but the one file and the one account, both named by
//     this package, and removes both before it ends; an account it could not
//     remove is tried again the next time, and the live watch reports it as a
//     new account meanwhile;
//   - before it adds the account it writes down, where only administrators can
//     write (internal/admindir), which account it is and until when, so the
//     live watch notes that account as the test's and raises no alarm. A
//     note that is not there, is too old or names another account changes
//     nothing: the watch then sees a new account like any other;
//   - the test file is made from scrambled bytes as it is written, so neither
//     whitehat's program nor its source holds it;
//   - it runs from whitehat's hourly task with administrator rights, at most
//     once in seven days, and only when the charter says so.
//
// What a passed test does not prove: that an attack would leave these signs.
// It shows that the antivirus, the watch and the messages were working at
// that moment.
package alarmtest

import (
	"bytes"
	"context"
	"crypto/rand"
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

	"whitehat/internal/feeds"
	"whitehat/internal/safefile"
)

const (
	// markerName says which account the test that runs now made, and until
	// when; the live watch reads it.
	markerName = "alarm-test-now.json"
	// seenName is the live watch's note that it saw the test's account.
	seenName = "alarm-test-seen.json"
	// recordName is how the last test went.
	recordName = "alarm-test.json"
	// folderName is where the test file is left.
	folderName = "alarm-test"

	// Every is how often the test runs. The hourly task runs it the first
	// hour after this has passed.
	Every = 7 * 24 * time.Hour
	// markerLife bounds how long a note of the test's account counts.
	markerLife = 15 * time.Minute

	// Table is the inventory table that carries the last test to the
	// owner's other computers.
	Table = "alarm_test"
)

// Results of a part.
const (
	Passed    = "passed"
	Failed    = "failed"
	Untried   = "untried"   // it could not be tried here; Why says why
	Unchecked = "unchecked" // done, but whether it worked could not be known
)

// Parts of the test.
const (
	Antivirus = "antivirus"
	Watch     = "watch"
	Phone     = "phone"
)

var accountRe = regexp.MustCompile(`^wh-test-[0-9a-f]{6}$`)

// ValidAccount says whether name is one this package makes.
func ValidAccount(name string) bool { return accountRe.MatchString(name) }

// Part is how one link of the chain did.
type Part struct {
	Name   string `json:"name"`
	Result string `json:"result"`
	Why    string `json:"why"`
}

// Record is how the last test went.
type Record struct {
	At      time.Time `json:"at"`
	Account string    `json:"account,omitempty"`
	Parts   []Part    `json:"parts"`
	// Dropped is when the test file was left, by this test and those of the
	// 35 days before, so that the antivirus's report of it is not taken for
	// an attack.
	Dropped []time.Time `json:"dropped,omitempty"`
	// Left is the accounts the test made and could not remove.
	Left []string `json:"left,omitempty"`
	// Problems are what went wrong around the test, in plain words.
	Problems []string `json:"problems,omitempty"`
}

// Part returns the part of that name.
func (r Record) Part(name string) (Part, bool) {
	for _, p := range r.Parts {
		if p.Name == name {
			return p, true
		}
	}
	return Part{}, false
}

// System is what the test changes on the computer. Each kind of system has
// its own (system_*.go); tests use a fake.
type System interface {
	// AddAccount adds a switched-off account that nobody can sign in with.
	AddAccount(ctx context.Context, name string) error
	// RemoveAccount removes that account again.
	RemoveAccount(ctx context.Context, name string) error
	// Antivirus says whether the antivirus is tested here; if not, why not.
	Antivirus() (bool, string)
}

// Options for Run.
type Options struct {
	Dir string // the admin-only folder (internal/admindir)
	Sys System
	Now func() time.Time
	// Watching says whether the live watch runs now; nil: it is not tried.
	Watching func() bool
	// Phone sends the test message with the code, and Delivered asks whether
	// the phone service has it (internal/notify). Phone nil: messages are
	// not switched on.
	Phone     func(ctx context.Context, code string) error
	Delivered func(ctx context.Context, code string, since time.Time) (bool, error)
	// NotCheckable is the error of Delivered that means the address cannot be
	// asked at all.
	NotCheckable error
	Sleep        func(time.Duration)
	Log          io.Writer
}

// Waits, as long as tests leave them.
var (
	fileWait  = 90 * time.Second
	fileStep  = 3 * time.Second
	watchWait = 4 * time.Minute
	watchStep = 10 * time.Second
	phoneWait = 20 * time.Second
)

// marker is the note of the test's account.
type marker struct {
	Account string    `json:"account"`
	Until   time.Time `json:"until"`
}

// seen is the live watch's note.
type seen struct {
	Account string    `json:"account"`
	At      time.Time `json:"at"`
}

// Running returns the account of a test that runs now, or "". The live watch
// calls it before each check.
func Running(dir string, now time.Time) string {
	var m marker
	if !readJSON(filepath.Join(dir, markerName), &m) || !ValidAccount(m.Account) || now.After(m.Until) || m.Until.Sub(now) > markerLife {
		return ""
	}
	return m.Account
}

// Saw notes that the live watch saw the test's account. It is written only
// for the account the note of the running test names.
func Saw(dir, account string, at time.Time) error {
	if Running(dir, at) != account {
		return errors.New("no alarm test with that account runs now")
	}
	return writeJSON(filepath.Join(dir, seenName), seen{Account: account, At: at.UTC()})
}

// sawAccount says whether the watch noted the account since a moment.
func sawAccount(dir, account string, since time.Time) bool {
	var s seen
	return readJSON(filepath.Join(dir, seenName), &s) && s.Account == account && !s.At.Before(since)
}

// Last returns the record of the last test.
func Last(dir string) (Record, bool) {
	var r Record
	if !readJSON(filepath.Join(dir, recordName), &r) || r.At.IsZero() {
		return Record{}, false
	}
	return r, true
}

// Due says whether a test is due: none yet, the last one is a week old, or a
// part of the last one failed or an account it made is still there and that
// was a day ago. A failure is tried again the next day, so that what the
// owner put right shows as right within a day and not a week later. An hour
// of slack keeps the hourly task from running it an hour late each time.
func Due(dir string, now time.Time) bool {
	r, ok := Last(dir)
	if !ok {
		return true
	}
	if r.failed() {
		return now.Sub(r.At) >= Again-time.Hour
	}
	return now.Sub(r.At) >= Every-time.Hour
}

// Again is how soon a test with a failed part runs again.
const Again = 24 * time.Hour

// failed says whether a part failed or an account was left.
func (r Record) failed() bool {
	if len(r.Left) > 0 {
		return true
	}
	for _, p := range r.Parts {
		if p.Result == Failed {
			return true
		}
	}
	return false
}

// Run runs the test once and keeps its record.
func Run(ctx context.Context, opt Options) (Record, error) {
	if opt.Sleep == nil {
		opt.Sleep = time.Sleep
	}
	if opt.Log == nil {
		opt.Log = io.Discard
	}
	rec := Record{At: opt.Now().UTC()}
	// What an earlier test left behind goes first.
	if last, ok := Last(opt.Dir); ok {
		// The times the test file was left are kept for 35 days: the report
		// looks at 30 days of the antivirus's log.
		for _, d := range last.Dropped {
			if rec.At.Sub(d) <= 35*24*time.Hour && len(rec.Dropped) < 20 {
				rec.Dropped = append(rec.Dropped, d)
			}
		}
		for _, a := range last.Left {
			if !ValidAccount(a) {
				continue
			}
			if err := opt.Sys.RemoveAccount(ctx, a); err != nil {
				rec.Left = append(rec.Left, a)
				rec.Problems = append(rec.Problems, "the test account "+a+" of an earlier test could not be removed: "+clean(err))
			}
		}
	}
	var m marker
	if readJSON(filepath.Join(opt.Dir, markerName), &m) && ValidAccount(m.Account) && !contains(rec.Left, m.Account) {
		// A test that did not end: its account may still be there.
		if err := opt.Sys.RemoveAccount(ctx, m.Account); err == nil {
			fmt.Fprintf(opt.Log, "removed the account %s an earlier test left\n", m.Account)
		}
	}
	code, account, err := codes()
	if err != nil {
		return rec, err
	}
	rec.Account = account
	rec.Parts = append(rec.Parts, antivirus(ctx, opt, code, &rec))
	rec.Parts = append(rec.Parts, watchPart(ctx, opt, account, &rec))
	rec.Parts = append(rec.Parts, phone(ctx, opt, code))
	os.Remove(filepath.Join(opt.Dir, markerName))
	os.Remove(filepath.Join(opt.Dir, seenName))
	for _, p := range rec.Parts {
		fmt.Fprintf(opt.Log, "%-10s %-9s %s\n", p.Name, p.Result, p.Why)
	}
	return rec, writeJSON(filepath.Join(opt.Dir, recordName), rec)
}

// codes makes the phone code (12 hex characters) and the account's name.
func codes() (code, account string, err error) {
	b := make([]byte, 9)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	return hex.EncodeToString(b[:6]), "wh-test-" + hex.EncodeToString(b[6:]), nil
}

// fileContent is what is left as the test file; tests change it, so that
// they never leave the real one.
var fileContent = testFile

// testFile is the antivirus test file, unscrambled as it is needed. The
// bytes are the standard test file, each xor 0xA5, so that neither this
// program nor its source is one an antivirus reports.
func testFile() []byte {
	b := []byte{
		0xfd, 0x90, 0xea, 0x84, 0xf5, 0x80, 0xe5, 0xe4, 0xf5, 0xfe, 0x91, 0xf9,
		0xf5, 0xff, 0xfd, 0x90, 0x91, 0x8d, 0xf5, 0xfb, 0x8c, 0x92, 0xe6, 0xe6,
		0x8c, 0x92, 0xd8, 0x81, 0xe0, 0xec, 0xe6, 0xe4, 0xf7, 0x88, 0xf6, 0xf1,
		0xe4, 0xeb, 0xe1, 0xe4, 0xf7, 0xe1, 0x88, 0xe4, 0xeb, 0xf1, 0xec, 0xf3,
		0xec, 0xf7, 0xf0, 0xf6, 0x88, 0xf1, 0xe0, 0xf6, 0xf1, 0x88, 0xe3, 0xec,
		0xe9, 0xe0, 0x84, 0x81, 0xed, 0x8e, 0xed, 0x8f,
	}
	for i := range b {
		b[i] ^= 0xA5
	}
	return b
}

// antivirus leaves the test file and watches whether the antivirus takes it.
func antivirus(_ context.Context, opt Options, code string, rec *Record) Part {
	p := Part{Name: Antivirus}
	if ok, why := opt.Sys.Antivirus(); !ok {
		p.Result, p.Why = Untried, why
		return p
	}
	dir := filepath.Join(opt.Dir, folderName)
	if err := safefile.MkdirAll(dir, 0o700); err != nil {
		p.Result, p.Why = Untried, "the folder for the test file could not be made: "+clean(err)
		return p
	}
	path := filepath.Join(dir, "whitehat-alarm-test-"+code+".txt")
	start := opt.Now()
	rec.Dropped = append(rec.Dropped, start.UTC())
	werr := os.WriteFile(path, fileContent(), 0o600)
	switch {
	case werr != nil && refusedAsVirus(werr):
		os.Remove(path)
		p.Result, p.Why = Passed, "the antivirus refused to let the test file be written"
		return p
	case werr != nil:
		os.Remove(path)
		p.Result, p.Why = Untried, "the test file could not be written: "+clean(werr)
		return p
	}
	for waited := time.Duration(0); ; waited += fileStep {
		if gone(path) {
			p.Result = Passed
			p.Why = fmt.Sprintf("the antivirus took the test file within %d seconds", int(opt.Now().Sub(start).Seconds()))
			return p
		}
		if waited >= fileWait {
			break
		}
		opt.Sleep(fileStep)
	}
	os.Remove(path)
	p.Result = Failed
	p.Why = fmt.Sprintf("the antivirus did not take its test file within %d seconds: its real-time protection is likely off", int(fileWait.Seconds()))
	return p
}

// gone says whether the test file is no longer there as it was written: it
// was removed, moved away, emptied, or may no longer be opened.
func gone(path string) bool {
	b, err := os.ReadFile(path)
	return err != nil || !bytes.Equal(b, fileContent())
}

// watchPart adds the test account and waits for the live watch to see it.
func watchPart(ctx context.Context, opt Options, account string, rec *Record) Part {
	p := Part{Name: Watch}
	switch {
	case opt.Watching == nil:
		p.Result, p.Why = Untried, "the live watch is not part of this test here"
		return p
	case !opt.Watching():
		p.Result, p.Why = Failed, "the live watch is not running, so nothing would notice an attack as it happens"
		return p
	}
	start := opt.Now()
	if err := writeJSON(filepath.Join(opt.Dir, markerName), marker{Account: account, Until: start.Add(markerLife).UTC()}); err != nil {
		p.Result, p.Why = Untried, "the note for the live watch could not be written: "+clean(err)
		return p
	}
	if err := opt.Sys.AddAccount(ctx, account); err != nil {
		p.Result, p.Why = Untried, "the test account could not be added: "+clean(err)
		// A part may have been made; removing it costs nothing.
		opt.Sys.RemoveAccount(ctx, account)
		return p
	}
	p.Result = Failed
	p.Why = fmt.Sprintf("the live watch did not notice a new account within %d minutes", int(watchWait.Minutes()))
	for waited := time.Duration(0); waited <= watchWait; waited += watchStep {
		if sawAccount(opt.Dir, account, start) {
			p.Result = Passed
			p.Why = fmt.Sprintf("the live watch noticed the new account within %d seconds", int(opt.Now().Sub(start).Seconds()))
			break
		}
		if ctx.Err() != nil {
			break
		}
		opt.Sleep(watchStep)
	}
	if err := opt.Sys.RemoveAccount(ctx, account); err != nil {
		rec.Left = append(rec.Left, account)
		rec.Problems = append(rec.Problems, "the test account "+account+" could not be removed; the next test tries again: "+clean(err))
	}
	return p
}

// phone sends the test message and asks whether it got there.
func phone(ctx context.Context, opt Options, code string) Part {
	p := Part{Name: Phone}
	if opt.Phone == nil {
		p.Result, p.Why = Untried, "phone messages are not switched on, so nobody would be told of an attack away from this computer"
		return p
	}
	since := opt.Now().Add(-time.Minute)
	if err := opt.Phone(ctx, code); err != nil {
		p.Result, p.Why = Failed, "the test message could not be sent: "+clean(err)
		return p
	}
	if opt.Delivered == nil {
		p.Result, p.Why = Unchecked, "the test message was sent; whether it got there is not checked"
		return p
	}
	opt.Sleep(phoneWait)
	ok, err := opt.Delivered(ctx, code, since)
	switch {
	case err != nil && opt.NotCheckable != nil && errors.Is(err, opt.NotCheckable):
		p.Result, p.Why = Unchecked, "the test message was sent; the address is not an ntfy topic, so whitehat cannot ask whether it got there. Look for it on your phone"
	case err != nil:
		p.Result, p.Why = Unchecked, "the test message was sent, and asking whether it got there failed: "+clean(err)
	case !ok:
		p.Result, p.Why = Failed, "the test message was sent, and the phone service does not have it"
	default:
		p.Result, p.Why = Passed, "the phone service has the test message"
	}
	return p
}

// Rows are the inventory table: one row a part, one for each time the test
// file was left, and one for each account the test could not remove.
func Rows(dir string) []map[string]string {
	r, ok := Last(dir)
	if !ok {
		return nil
	}
	at := r.At.UTC().Format(time.RFC3339)
	var out []map[string]string
	for _, p := range r.Parts {
		out = append(out, map[string]string{"kind": "part", "at": at, "name": p.Name, "result": p.Result, "why": clip(p.Why)})
	}
	for _, d := range r.Dropped {
		out = append(out, map[string]string{"kind": "dropped", "at": d.UTC().Format(time.RFC3339)})
	}
	for _, a := range r.Left {
		if ValidAccount(a) {
			out = append(out, map[string]string{"kind": "left", "at": at, "account": a})
		}
	}
	return out
}

// FromRows reads the table back.
func FromRows(rows []map[string]string) (Record, bool) {
	var r Record
	for _, row := range rows {
		at, err := time.Parse(time.RFC3339, row["at"])
		if err != nil {
			continue
		}
		switch row["kind"] {
		case "part":
			r.At = at
			switch row["result"] {
			case Passed, Failed, Untried, Unchecked:
			default:
				continue
			}
			switch row["name"] {
			case Antivirus, Watch, Phone:
				r.Parts = append(r.Parts, Part{Name: row["name"], Result: row["result"], Why: clip(row["why"])})
			}
		case "dropped":
			r.Dropped = append(r.Dropped, at)
		case "left":
			if ValidAccount(row["account"]) {
				r.Left = append(r.Left, row["account"])
			}
		}
	}
	return r, !r.At.IsZero()
}

func clip(s string) string {
	s = feeds.Clean(s)
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

func clean(err error) string { return clip(strings.TrimSpace(err.Error())) }

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func readJSON(path string, v any) bool {
	st, err := os.Stat(path)
	if err != nil || st.Size() > 64<<10 {
		return false
	}
	b, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(b, v) == nil
}

func writeJSON(path string, v any) error {
	b, _ := json.MarshalIndent(v, "", "  ")
	return safefile.Write(path, append(b, '\n'), 0o644)
}
