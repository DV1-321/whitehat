// Package inquiry lets whitehat keep at a question from one round to the
// next. When a briefing could not settle a finding, a round opens a line of
// inquiry about it. Each later round that finds a newer inventory of that
// host has the local model look again, and shows it what the earlier rounds
// looked up, so it can say what changed. The line ends when the finding is
// gone, when the owner answers, when the model reaches an opinion that passes
// the evidence check, or when it has gone on long enough.
//
// What it may do is small, and the same as an investigation:
//   - a look is one investigation (internal/investigate): the model picks
//     from the fixed list of lookups, which read the inventories already in
//     the environment folder and the charter. No host is reached and nothing
//     changes;
//   - when a line is opened, continued and closed is a fixed rule in this
//     file. No model opens one, words one, or decides that it is over;
//   - what a line ends with is a model's opinion. The finding stays open, the
//     score stays as it is, and the question whitehat put to the owner stands
//     until the owner answers it;
//   - at most MaxOpen lines are open, at most PerRound looks are made in a
//     round, and a line ends after MaxLooks looks or MaxAge. A closed line is
//     kept 30 days, like the other dated records.
package inquiry

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"whitehat/internal/safefile"
	"whitehat/internal/wording"
)

const (
	// File is where the lines are kept, in the agent's folder of the
	// environment.
	File = "inquiries.json"
	// MaxOpen is how many lines may be open at a time.
	MaxOpen = 5
	// PerRound is how many looks one round makes.
	PerRound = 2
	// MaxLooks is how many looks one line gets.
	MaxLooks = 5
	// MaxAge is how long a line may stay open.
	MaxAge = 14 * 24 * time.Hour
	// kept is how long a closed line is kept.
	kept = 30 * 24 * time.Hour
	// maxResult bounds what is kept of one lookup's result.
	maxResult = 600
)

// Step is one lookup of a look, and what it returned (clipped).
type Step struct {
	Lookup string `json:"lookup"`
	Arg    string `json:"arg,omitempty"`
	Result string `json:"result"`
}

// Look is one time a round looked again.
type Look struct {
	At        time.Time `json:"at"`
	Inventory time.Time `json:"inventory"` // when the inventory that was read was collected
	Model     string    `json:"model"`
	Record    string    `json:"investigation,omitempty"` // the ID of the kept investigation
	Steps     []Step    `json:"lookups"`
	Verdict   string    `json:"verdict"`       // expected, suspicious or unsure
	Why       string    `json:"why,omitempty"` // empty: no opinion that passed the evidence check
}

// Line is one line of inquiry.
type Line struct {
	ID       string    `json:"id"`
	Key      string    `json:"finding"`
	Title    string    `json:"title"`
	Host     string    `json:"host"`
	Severity string    `json:"severity"`
	Question string    `json:"question"` // whitehat's fixed words for this kind of finding
	Opened   time.Time `json:"opened"`
	// Seen is when the newest inventory a look (or the briefing that opened
	// the line) has read was collected. A round looks again only at a newer one.
	Seen   time.Time `json:"seen"`
	Looks  []Look    `json:"looks,omitempty"`
	Closed time.Time `json:"closed,omitempty"`
	// Outcome says how it ended: gone (the finding is no longer open),
	// answered (the owner answered), expected or suspicious (the model's
	// opinion), unsettled (it went on long enough without one).
	Outcome string `json:"outcome,omitempty"`
}

// Open reports whether the line is still followed.
func (l *Line) Open() bool { return l.Closed.IsZero() }

func path(env string) string { return filepath.Join(env, "agent", File) }

// Load reads the lines of an environment folder, oldest first.
func Load(env string) []Line {
	p := path(env)
	if st, err := os.Stat(p); err != nil || st.Size() > 4<<20 {
		return nil
	}
	b, err := os.ReadFile(p)
	var out []Line
	if err != nil || json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

func save(env string, lines []Line) error {
	if err := safefile.MkdirAll(filepath.Dir(path(env)), 0o750); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(lines, "", "  ")
	return safefile.Write(path(env), append(b, '\n'), 0o640)
}

// Asked is one question whitehat has for the owner now (internal/brief).
type Asked struct {
	Key, Title, Host, Severity, Question string
}

// Input is what a round knows when it brings the lines up to date.
type Input struct {
	Questions []Asked              // most severe first
	Open      map[string]bool      // the keys of the open findings
	Answered  map[string]bool      // those the owner answered on the evidence they rest on now
	Inventory map[string]time.Time // host -> when its newest inventory was collected
}

// Result says what Sync did.
type Result struct {
	Opened, Looked, Closed int
}

// Sync brings the lines up to date: it closes those that are over, opens one
// for each question that has none, and has look read again for the open ones
// whose host has a newer inventory. look is nil when the round has no model;
// it returns nil when the model gave nothing that could be used, and then the
// line waits for the next round.
func Sync(env string, in Input, look func(l Line) *Look, now time.Time) (Result, error) {
	old := Load(env)
	var res Result
	var lines []Line
	open := 0
	for _, l := range old {
		if !l.Open() && now.Sub(l.Closed) > kept {
			continue
		}
		if l.Open() {
			switch {
			case !in.Open[l.Key]:
				l.Closed, l.Outcome = now, "gone"
			case in.Answered[l.Key]:
				l.Closed, l.Outcome = now, "answered"
			case len(l.Looks) >= MaxLooks || now.Sub(l.Opened) > MaxAge:
				l.Closed, l.Outcome = now, "unsettled"
			}
			if l.Open() {
				open++
			} else {
				res.Closed++
			}
		}
		lines = append(lines, l)
	}
	// A finding gets one line in the time a closed one is kept: a line that
	// ended is not opened again for the same finding.
	had := map[string]bool{}
	for _, l := range lines {
		had[l.Key] = true
	}
	for _, q := range in.Questions {
		if open >= MaxOpen {
			break
		}
		if had[q.Key] || !in.Open[q.Key] || in.Answered[q.Key] {
			continue
		}
		id := make([]byte, 6)
		if _, err := rand.Read(id); err != nil {
			return res, err
		}
		lines = append(lines, Line{ID: hex.EncodeToString(id), Key: q.Key, Title: q.Title, Host: q.Host, Severity: q.Severity,
			Question: q.Question, Opened: now, Seen: in.Inventory[q.Host]})
		had[q.Key] = true
		open++
		res.Opened++
	}
	if look != nil {
		// The line that was looked at longest ago comes first.
		var due []int
		for i, l := range lines {
			if l.Open() && in.Inventory[l.Host].After(l.Seen) {
				due = append(due, i)
			}
		}
		sort.SliceStable(due, func(a, b int) bool { return lines[due[a]].Seen.Before(lines[due[b]].Seen) })
		for n, i := range due {
			if n >= PerRound {
				break
			}
			lk := look(lines[i])
			if lk == nil {
				continue
			}
			for j := range lk.Steps {
				if len(lk.Steps[j].Result) > maxResult {
					lk.Steps[j].Result = wording.Cut(lk.Steps[j].Result, maxResult)
				}
			}
			l := &lines[i]
			l.Looks, l.Seen = append(l.Looks, *lk), in.Inventory[l.Host]
			res.Looked++
			if lk.Why != "" && (lk.Verdict == "expected" || lk.Verdict == "suspicious") {
				l.Closed, l.Outcome = now, lk.Verdict
				res.Closed++
			}
		}
	}
	if len(lines) == 0 && len(old) == 0 {
		return res, nil
	}
	return res, save(env, lines)
}

// Earlier is what the earlier looks of a line found, for the model that
// looks next. Everything in it came from a host's inventory or from a model,
// so the investigation hands it over as data.
func (l *Line) Earlier() string {
	if len(l.Looks) == 0 {
		return ""
	}
	var b strings.Builder
	for i, lk := range l.Looks {
		fmt.Fprintf(&b, "Look %d, on %s, in the inventory collected %s:\n", i+1, lk.At.UTC().Format("2006-01-02"), lk.Inventory.UTC().Format("2006-01-02 15:04 UTC"))
		for _, s := range lk.Steps {
			fmt.Fprintf(&b, "  %s %s -> %s\n", s.Lookup, s.Arg, strings.Join(strings.Fields(s.Result), " "))
		}
		fmt.Fprintf(&b, "  The opinion then: %s\n", lk.Verdict)
	}
	return b.String()
}

var outcomes = map[string]string{
	"gone":       "the finding is no longer open",
	"answered":   "you answered the question",
	"expected":   "the model came to the opinion that this is probably expected",
	"suspicious": "the model came to the opinion that this is suspicious",
	"unsettled":  "it went on as long as a line may, and the model could not settle it",
}

// Outcome says how a line ended, in whitehat's words.
func Outcome(o string) string {
	if w, ok := outcomes[o]; ok {
		return w
	}
	return "it ended"
}

// Text is one line for a terminal: every look with its lookups.
func (l *Line) Text() string {
	const stamp = "2006-01-02 15:04 UTC"
	var b strings.Builder
	fmt.Fprintf(&b, "Line of inquiry %s\nFinding: %s\nOn: %s (%s)\nThe question to you: %s\nOpened: %s\n", l.ID, l.Title, l.Host, l.Severity, l.Question, l.Opened.UTC().Format(stamp))
	if len(l.Looks) == 0 {
		b.WriteString("\nNo round has looked again yet: it waits for an inventory of " + l.Host + " newer than the one of " + l.Seen.UTC().Format(stamp) + ".\n")
	}
	for i, lk := range l.Looks {
		fmt.Fprintf(&b, "\nLook %d, %s, by %s, in the inventory collected %s:\n", i+1, lk.At.UTC().Format(stamp), lk.Model, lk.Inventory.UTC().Format(stamp))
		for _, s := range lk.Steps {
			fmt.Fprintf(&b, "  %s %s\n", s.Lookup, s.Arg)
			for _, r := range strings.Split(strings.TrimRight(s.Result, "\n"), "\n") {
				b.WriteString("     " + r + "\n")
			}
		}
		fmt.Fprintf(&b, "  Its opinion: %s\n", lk.Verdict)
		if lk.Why != "" {
			b.WriteString("  " + lk.Why + "\n")
		} else {
			b.WriteString("  (no explanation that passed the evidence check)\n")
		}
	}
	if l.Open() {
		b.WriteString("\nStill followed. whitehat looks again when a newer inventory of " + l.Host + " arrives.\n")
	} else {
		fmt.Fprintf(&b, "\nEnded %s: %s.\n", l.Closed.UTC().Format(stamp), Outcome(l.Outcome))
	}
	b.WriteString("A model's opinion changes nothing: the finding stays open and its score stays as it is until you answer or fix it.\n")
	return b.String()
}
