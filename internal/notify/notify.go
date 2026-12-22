// Package notify is how whitehat reaches the owner when nobody is looking at
// the computer it runs on: one short message, sent to one address the owner
// chose.
//
// It is deliberately narrow:
//   - it is off unless the charter says notifications: urgent AND the owner
//     has set an address with "whitehat notify -to". Either alone sends
//     nothing;
//   - the words of every message are fixed in this file. The only things
//     placed in them are a count, if the owner set one a label the owner
//     typed for this computer, and the 16 hex characters that anchor the
//     evidence record. No host name, user, address, path, finding or
//     word of a model ever leaves in a message;
//   - the address must be https (http only to this computer itself), carry no
//     user name or password, and is never followed to another place;
//   - what the other side answers is not read: only whether it said yes. The
//     one exception is the weekly alarm test (Delivered): it asks an ntfy
//     address once for the messages of the last minutes and looks only for
//     the test code it just sent. Nothing else of that answer is kept, shown
//     or acted on.
//
// The message is a plain-text POST with a Title header, which is what ntfy
// (self-hosted or ntfy.sh) takes as it is. Whoever runs that address learns
// that a whitehat exists at this network's public address and when it called.
package notify

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"whitehat/internal/safefile"
	"whitehat/internal/wording"
)

const (
	dir      = "agent"
	toFile   = "notify-to.json"
	lastFile = "notify-last.json"
	timeout  = 10 * time.Second
)

// Kinds of message. Each has fixed words below.
const (
	Urgent = "urgent" // the round has new urgent things for the owner
	Attack = "attack" // the live watch saw two or more signs of an attack, or a tripped decoy, and did not cut the network
	Cut    = "cut"    // the live watch is cutting this computer off the network
	Test   = "test"   // the owner asked for a test
	Seal   = "seal"   // the charter was changed without the owner's passphrase
	Off    = "off"    // phone messages were switched off after the charter was sealed with them on
	Shared = "shared" // sharing of decisions was switched on after the charter was sealed without it
	// Answers: answers "I expect this" were confirmed at the computer.
	Answers = "answers"
	// Self: whitehat's own program files are not the published ones.
	Self = "self"
	// Repaired: whitehat put its published program files back alone.
	Repaired = "repaired"
	// Unsigned: what is published as whitehat's release is not signed by its owner.
	Unsigned = "unsigned"
	// Updated: whitehat installed its newest release alone.
	Updated = "updated"
	// Undone: it took that update back, because the new version did not work.
	Undone = "undone"
	// Stuck: an update did not work, and neither did taking it back.
	Stuck = "stuck"
	// FixedAlone: whitehat applied the fix of a finding by itself.
	FixedAlone = "fixed"
	// AlarmTest: the weekly alarm test; the message carries its test code.
	AlarmTest = "alarmtest"
	// Backups: the backups of this computer stopped; count is the days since
	// the newest.
	Backups = "backups"
)

var labelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,30}$`)

// To is where messages go, as the owner set it.
type To struct {
	URL   string `json:"url"`
	Label string `json:"label,omitempty"` // the owner's own name for this computer, or ""
}

// Last is how the last message went.
type Last struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind"`
	OK   bool      `json:"ok"`
	Note string    `json:"note,omitempty"` // why it failed, in whitehat's words
}

// ValidURL says why s cannot be used as the address, or nil.
func ValidURL(s string) error {
	if len(s) > 500 || strings.ContainsAny(s, " \t\r\n") {
		return fmt.Errorf("the address is too long or has a space in it")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return fmt.Errorf("that is not an address of the form https://host/path")
	}
	if u.User != nil {
		return fmt.Errorf("the address must not carry a user name or password")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if ip := net.ParseIP(u.Hostname()); u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("http is only taken for this computer itself (localhost); anywhere else needs https")
		}
	default:
		return fmt.Errorf("the address must start with https://")
	}
	return nil
}

// DefaultServer is the public ntfy, used when the owner names no server.
const DefaultServer = "https://ntfy.sh"

// topicLetters leaves out the characters that are easy to mistake for one
// another when typed into a phone (0 o, 1 l i).
const topicLetters = "abcdefghjkmnpqrstuvwxyz23456789"

var topicRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// NewAddress makes an address on an ntfy server with a topic nobody can
// guess: 20 random characters (about 99 bits) in four groups, short enough to
// type into a phone once. server is "" for the public ntfy or the address of
// the owner's own, without a topic.
func NewAddress(server string) (string, error) {
	if server == "" {
		server = DefaultServer
	}
	server = strings.TrimRight(server, "/")
	if err := ValidURL(server); err != nil {
		return "", err
	}
	if u, _ := url.Parse(server); u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("give the server only, like https://ntfy.example; whitehat adds the topic")
	}
	var b strings.Builder
	buf := make([]byte, 1)
	for b.Len() < 23 {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		if int(buf[0]) >= 256-256%len(topicLetters) {
			continue // keep every letter equally likely
		}
		if n := b.Len(); n == 5 || n == 11 || n == 17 {
			b.WriteByte('-')
		}
		b.WriteByte(topicLetters[int(buf[0])%len(topicLetters)])
	}
	return server + "/" + b.String(), nil
}

// Parts splits an address into the server and the topic, as the ntfy app
// asks for them. ok is false when the address is not of the form
// server/topic; it is then shown whole.
func Parts(address string) (server, topic string, ok bool) {
	u, err := url.Parse(address)
	if err != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", false
	}
	topic = strings.TrimPrefix(u.Path, "/")
	if !topicRe.MatchString(topic) {
		return "", "", false
	}
	return u.Scheme + "://" + u.Host, topic, true
}

// ValidLabel says whether s can be the label of this computer.
func ValidLabel(s string) bool { return s == "" || labelRe.MatchString(s) }

// Set stores where messages go.
func Set(env string, t To) error {
	if err := ValidURL(t.URL); err != nil {
		return err
	}
	if !ValidLabel(t.Label) {
		return fmt.Errorf("the label may hold lower-case letters, digits, dot, dash and underscore, at most 31 characters")
	}
	if err := safefile.MkdirAll(filepath.Join(env, dir), 0o750); err != nil {
		return err
	}
	b, _ := json.Marshal(t)
	return safefile.Write(filepath.Join(env, dir, toFile), append(b, '\n'), 0o600)
}

// Clear removes the address. No address: no message.
func Clear(env string) error {
	err := os.Remove(filepath.Join(env, dir, toFile))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Load returns where messages go, if an address is set and still valid.
func Load(env string) (To, bool) {
	var t To
	b, err := os.ReadFile(filepath.Join(env, dir, toFile))
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &t) != nil || ValidURL(t.URL) != nil || !ValidLabel(t.Label) {
		return To{}, false
	}
	return t, true
}

// LastSent returns how the last message went, if one was tried.
func LastSent(env string) (Last, bool) {
	var l Last
	b, err := os.ReadFile(filepath.Join(env, dir, lastFile))
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &l) != nil || l.At.IsZero() {
		return Last{}, false
	}
	return l, true
}

// Message returns the title and the text of a message. It is the whole of
// what leaves this computer.
func Message(kind string, count int, label string) (title, text string, ok bool) {
	on := "a computer"
	if label != "" {
		on = label
	}
	switch kind {
	case Urgent:
		return "whitehat needs you", fmt.Sprintf("whitehat on %s has %s for you that were not there before. Open the overview and read the agent's list.", on, wording.Count(count, "urgent thing", "urgent things")), true
	case Attack:
		return "whitehat: signs of an attack", "whitehat on " + on + " saw signs of an attack in the last 30 minutes: two or more different signs, or a decoy that was tripped. It did NOT cut the network. If you cannot explain them, disconnect that computer.", true
	case Cut:
		return "whitehat: cutting the network", "whitehat on " + on + " saw two or more signs of an attack and is cutting that computer off the network now. Programs already running there keep running.", true
	case Seal:
		return "whitehat: its rules were changed", "The charter of whitehat on " + on + " was changed without your passphrase. whitehat ignores the change and keeps to the charter you sealed. If that was not you, somebody on that computer tried to change what whitehat may do.", true
	case Off:
		return "whitehat: phone messages switched off", "Phone messages from whitehat on " + on + " were switched off after you sealed its charter. Until they are switched on again, the only message it still sends is the one about a broken seal. If that was not you, somebody on that computer can write whitehat's charter.", true
	case Shared:
		return "whitehat: sharing switched on", "Sharing of your decisions with the pool was switched on for whitehat on " + on + " after you sealed its charter without it. If that was not you, somebody on that computer can write whitehat's charter; set share_decisions back to off there.", true
	case Answers:
		return "whitehat: answers confirmed", fmt.Sprintf("Answers \"I expect this\" about %s were confirmed at the keyboard of %s, with administrator rights. Those findings are no longer counted as open. If that was not you, somebody is at that computer.", wording.Count(count, "finding", "findings"), on), true
	case Self:
		return "whitehat: its own files changed", "The program files of whitehat on " + on + " are not the ones of the release it says it is, or its program folder can be changed without administrator rights. Until that is put right, do not rely on what it reports from that computer. Run \"whitehat selfcheck\" there.", true
	case Repaired:
		return "whitehat: repaired itself", "The program files of whitehat on " + on + " were not the published ones, and whitehat put the published files of its release back. Something on that computer changed them: look at what else changed there.", true
	case Unsigned:
		return "whitehat: a release is not signed", "What is published as a release of whitehat is not signed with its owner's key. whitehat on " + on + " installs nothing from it. Do not install it by hand either until you know why.", true
	case Updated:
		return "whitehat: updated itself", "whitehat on " + on + " installed its newest release by itself, as its charter allows, and checked that it works.", true
	case Undone:
		return "whitehat: took an update back", "whitehat on " + on + " installed its newest release, found that it did not work there, and put the version before it back. It does not try that release again.", true
	case Stuck:
		return "whitehat: an update went wrong", "whitehat on " + on + " could not finish an update of itself, and could not put the version before it back either. Until you install whitehat there again, do not rely on it on that computer.", true
	case FixedAlone:
		return "whitehat: fixed by itself", fmt.Sprintf("whitehat on %s fixed %s by itself, as its charter allows. The overview lists each under \"What whitehat did by itself\", and \"whitehat fix -undo -key\" reverses one that can be reversed.", on, wording.Count(count, "problem", "problems")), true
	case Test:
		return "whitehat test", "This is a test from whitehat on " + on + ". Real messages hold fixed words and a count, as this one does.", true
	case AlarmTest:
		return "whitehat: weekly alarm test", "This is the weekly alarm test of whitehat on " + on + ". Nothing needs doing: this message arriving is the test passing.", true
	case Backups:
		return "whitehat: backups stopped", fmt.Sprintf("whitehat on %s found that the backups of that computer have stopped: the newest is %s old. Open the overview: the finding there says how to start them again.", on, wording.Count(count, "day", "days")), true
	}
	return "", "", false
}

// Send posts one message to the owner's address and notes how it went. The
// caller has checked that the charter allows it. doer is nil outside tests.
func Send(ctx context.Context, env, kind string, count int, now time.Time, doer *http.Client) error {
	return SendAnchored(ctx, env, kind, count, "", now, doer)
}

var anchorRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// SendAnchored is Send with the anchor of the evidence record added to the
// text (internal/locker): 16 hex characters made from hashes on this computer,
// which say nothing about what was seen. Once it is on the owner's phone, a
// later rewrite of the record on this computer no longer matches it. An
// anchor of any other form is left out.
func SendAnchored(ctx context.Context, env, kind string, count int, anchor string, now time.Time, doer *http.Client) error {
	t, ok := Load(env)
	if !ok {
		return fmt.Errorf("no address is set (whitehat notify -env <folder> -to https://...)")
	}
	title, text, ok := Message(kind, count, t.Label)
	if !ok {
		return fmt.Errorf("unknown kind of message %q", kind)
	}
	if anchorRe.MatchString(anchor) {
		text += " Evidence anchor: " + anchor + ". Keep this message: whitehat evidence -env <folder> shows whether the record still matches it."
	}
	err := post(ctx, t.URL, title, text, doer)
	l := Last{At: now.UTC(), Kind: kind, OK: err == nil}
	if err != nil {
		l.Note = err.Error()
	}
	b, _ := json.Marshal(l)
	safefile.MkdirAll(filepath.Join(env, dir), 0o750)
	safefile.Write(filepath.Join(env, dir, lastFile), append(b, '\n'), 0o640)
	return err
}

var codeRe = regexp.MustCompile(`^[0-9a-f]{12}$`)

// codeLine is how a test code is written into a message, and looked for.
func codeLine(code string) string { return "Test code: " + code + "." }

// SendTest sends the alarm test's message with its code: 12 hex characters
// the test made at random, which say nothing about this computer.
func SendTest(ctx context.Context, env, code string, now time.Time, doer *http.Client) error {
	if !codeRe.MatchString(code) {
		return fmt.Errorf("a test code is 12 hex characters")
	}
	t, ok := Load(env)
	if !ok {
		return fmt.Errorf("no address is set (whitehat notify -env <folder> -to https://...)")
	}
	title, text, _ := Message(AlarmTest, 0, t.Label)
	err := post(ctx, t.URL, title, text+" "+codeLine(code), doer)
	l := Last{At: now.UTC(), Kind: AlarmTest, OK: err == nil}
	if err != nil {
		l.Note = err.Error()
	}
	b, _ := json.Marshal(l)
	safefile.MkdirAll(filepath.Join(env, dir), 0o750)
	safefile.Write(filepath.Join(env, dir, lastFile), append(b, '\n'), 0o640)
	return err
}

// ErrNotCheckable means the address is not one whose messages whitehat can
// ask for (an ntfy server and topic), so whether a message got there is not
// known.
var ErrNotCheckable = fmt.Errorf("the address is not an ntfy topic, so whitehat cannot ask whether the message got there")

// Delivered asks the ntfy server of the owner's address, once, for the
// messages of its topic since a moment, and says whether one of them holds
// the test code. It is the only answer of the other side this package reads:
// at most 256 KiB, looked through for that exact text and dropped.
func Delivered(ctx context.Context, env, code string, since time.Time, doer *http.Client) (bool, error) {
	if !codeRe.MatchString(code) {
		return false, fmt.Errorf("a test code is 12 hex characters")
	}
	t, ok := Load(env)
	if !ok {
		return false, fmt.Errorf("no address is set")
	}
	server, topic, ok := Parts(t.URL)
	if !ok {
		return false, ErrNotCheckable
	}
	if doer == nil {
		doer = &http.Client{}
	}
	c := *doer
	c.Timeout = timeout
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	u := server + "/" + topic + "/json?poll=1&since=" + fmt.Sprint(since.Unix())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, fmt.Errorf("the address could not be used")
	}
	req.Header.Set("User-Agent", "whitehat")
	resp, err := c.Do(req)
	if err != nil {
		return false, fmt.Errorf("the address did not answer within %s", timeout)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return false, fmt.Errorf("the address answered with status %d", resp.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	want := codeLine(code)
	for _, line := range strings.Split(string(b), "\n") {
		var m struct {
			Event   string `json:"event"`
			Message string `json:"message"`
		}
		if json.Unmarshal([]byte(line), &m) == nil && m.Event == "message" && strings.Contains(m.Message, want) {
			return true, nil
		}
	}
	return false, nil
}

func post(ctx context.Context, to, title, text string, doer *http.Client) error {
	if doer == nil {
		doer = &http.Client{}
	}
	c := *doer
	c.Timeout = timeout
	// Never go on to another place than the one the owner typed.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, strings.NewReader(text))
	if err != nil {
		return fmt.Errorf("the address could not be used")
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Title", title)
	req.Header.Set("User-Agent", "whitehat")
	resp, err := c.Do(req)
	if err != nil {
		// The error of the transport can quote the address; the address can
		// hold a private topic, so it is not repeated in a record.
		return fmt.Errorf("the address did not answer within %s", timeout)
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the address answered with status %d", resp.StatusCode)
	}
	return nil
}
