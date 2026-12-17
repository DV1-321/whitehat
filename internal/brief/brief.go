// Package brief writes the briefing: after an assessment, whitehat has the
// local model look into the findings it has not briefed the owner on yet, by
// itself, and puts the results on one page.
//
// It is the investigator (internal/investigate) run without a button press,
// so the same limits hold, and a few more because nobody is watching:
//
//   - it reads the newest assessment and the inventories already collected,
//     and nothing else. No host is reached and nothing on any host changes;
//   - the model is never shown the catalogue of fixes here, so a briefing
//     cannot suggest one. A fix starts with a person, on the finding;
//   - a briefing changes no finding and no score. It is a reading list;
//   - the words of a briefing are whitehat's own. The only text of a model in
//     it is an explanation that passed the investigator's evidence check;
//   - it looks into at most Max findings a time, most severe and newest
//     first, and stops when its time is up. What is left waits for the next
//     briefing;
//   - a finding is looked into once for the evidence it rests on. It comes up
//     again only when that evidence changes, or when the earlier briefing has
//     been trimmed away with the other dated logs;
//   - a finding the owner has already answered, on the same evidence, is left
//     out: the owner's answer outranks a model's opinion.
package brief

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
	"whitehat/internal/investigate"
	"whitehat/internal/safefile"
)

const (
	// Dir is the folder of the environment that keeps the briefings.
	Dir = "briefings"
	// Max is how many findings one briefing looks into unless told otherwise.
	Max = 5
	// MaxLimit is the most a person can ask for in one briefing.
	MaxLimit = 20
)

// Opinion is what one model made of a finding.
type Opinion struct {
	Model   string `json:"model"`
	Verdict string `json:"verdict"`       // expected, suspicious or unsure
	Why     string `json:"why,omitempty"` // empty: no opinion that could be used
	Record  string `json:"investigation"` // the ID of the kept investigation
	Lookups int    `json:"lookups"`
	// Planted: text from the host looks written to steer a model.
	Planted bool `json:"planted,omitempty"`
}

// Item is one finding of a briefing.
type Item struct {
	Key      string   `json:"finding"`
	Title    string   `json:"title"`
	Host     string   `json:"host"`
	Severity string   `json:"severity"`
	Evidence []string `json:"evidence,omitempty"`
	New      bool     `json:"new"`     // not in the assessment before this one
	Fixable  bool     `json:"fixable"` // the finding names a built-in fix
	// Group says where the item stands: "look" (a model finds it suspicious,
	// two models disagree, or its text looks written to mislead a model), "expected" (every usable opinion says so) or
	// "open" (no usable opinion, or the model was not sure).
	Group    string    `json:"group"`
	Opinions []Opinion `json:"opinions"`
	// Owner is the person's own earlier answer, given on other evidence.
	Owner *investigate.Owner `json:"owner_decision,omitempty"`
}

// Briefing is the record of one run.
type Briefing struct {
	ID         string    `json:"id"`
	At         time.Time `json:"at"`
	Assessment time.Time `json:"assessment"` // the assessment it is about
	Models     []string  `json:"models"`
	Items      []Item    `json:"items"`
	Waiting    int       `json:"waiting"`  // due, and left for the next briefing
	Answered   int       `json:"answered"` // left out: the owner already answered
	Open       int       `json:"open"`     // open findings in that assessment
	Stopped    string    `json:"stopped,omitempty"`
}

// Model is one model that looks into the findings.
type Model struct {
	Name string
	Ask  investigate.Ask
}

var sevOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

// Due picks the findings a briefing should look into, in order: those that
// are open, are about a host, have not been answered by the owner on the same
// evidence and have not been in a kept briefing on the same evidence. New
// findings come first, then the most severe. It also returns how many were
// left out because the owner had answered.
func Due(open []assess.Finding, isNew map[string]bool, decisions []decide.Decision, past []Briefing) (due []assess.Finding, answered int) {
	briefed := map[string][][]string{}
	for _, b := range past {
		for _, it := range b.Items {
			briefed[it.Key] = append(briefed[it.Key], it.Evidence)
		}
	}
	for _, f := range open {
		if f.Host == "" || f.Severity == "info" {
			continue
		}
		if d := decide.Latest(decisions, f.Key); d != nil && decide.SameEvidence(d.Evidence, f.Evidence) {
			answered++
			continue
		}
		seen := false
		for _, ev := range briefed[f.Key] {
			if decide.SameEvidence(ev, f.Evidence) {
				seen = true
			}
		}
		if !seen {
			due = append(due, f)
		}
	}
	sort.SliceStable(due, func(i, j int) bool {
		a, b := due[i], due[j]
		if isNew[a.Key] != isNew[b.Key] {
			return isNew[a.Key]
		}
		if sevOrder[a.Severity] != sevOrder[b.Severity] {
			return sevOrder[a.Severity] < sevOrder[b.Severity]
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.Key < b.Key
	})
	return due, answered
}

// group sorts an item by what the usable opinions say.
func group(ops []Opinion) string {
	expected, suspicious := 0, 0
	for _, o := range ops {
		if o.Planted {
			return "look"
		}
		if o.Why == "" {
			continue
		}
		switch o.Verdict {
		case "expected":
			expected++
		case "suspicious":
			suspicious++
		}
	}
	switch {
	case suspicious > 0:
		return "look"
	case expected > 0 && expected == len(ops):
		return "expected"
	}
	// Also when one model says expected and the other is unsure or unusable:
	// there is no second opinion, so it is not settled.
	return "open"
}

// Run looks into the due findings, at most limit of them, with each model
// separately, and returns the briefing. Every investigation is kept in the
// environment folder like one started from the page. It stops early when ctx
// ends; what was not reached is counted as waiting.
func Run(ctx context.Context, env string, due []assess.Finding, isNew map[string]bool, models []Model, limit int, now func() time.Time) *Briefing {
	b := &Briefing{At: now()}
	nb := make([]byte, 8)
	rand.Read(nb)
	b.ID = hex.EncodeToString(nb)
	for _, m := range models {
		b.Models = append(b.Models, m.Name)
	}
	if limit < 1 {
		limit = Max
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	failed := 0
	for i, f := range due {
		if len(b.Items) >= limit {
			b.Waiting += len(due) - i
			break
		}
		if ctx.Err() != nil {
			b.Waiting += len(due) - i
			b.Stopped = "The time allowed for a briefing ran out."
			break
		}
		c, err := investigate.Load(env, f.Key, now())
		if err != nil {
			continue // not a finding an investigation can take; nothing to say
		}
		it := Item{Key: f.Key, Title: f.Title, Host: f.Host, Severity: f.Severity, Evidence: f.Evidence, New: isNew[f.Key], Fixable: len(f.Fixes) > 0}
		var reps []*investigate.Report
		for _, m := range models {
			if ctx.Err() != nil {
				break
			}
			reps = append(reps, investigate.Run(ctx, c, m.Name, false, m.Ask, now()))
		}
		if len(reps) < len(models) {
			b.Waiting += len(due) - i
			b.Stopped = "The time allowed for a briefing ran out."
			break
		}
		if len(reps) == 2 {
			reps[0].Pair, reps[1].Pair = reps[1].ID, reps[0].ID
		}
		lookups := 0
		for _, r := range reps {
			lookups += len(r.Steps)
		}
		if lookups == 0 {
			// No model looked anything up, so nothing was learned. The finding
			// is not counted as briefed and comes up again next time. Twice
			// before anything worked means the model is not there at all.
			failed++
			b.Waiting++
			if failed >= 2 && len(b.Items) == 0 {
				b.Waiting = len(due)
				b.Stopped = "The model gave nothing that could be used for the first findings, so the briefing stopped. Check that Ollama is running and the model is installed."
				if modelReplied(reps) {
					// It was there and replied, but not in the form asked for:
					// Ollama is fine, the model is not up to it.
					b.Stopped = "The model answered, but with nothing whitehat could use for the first findings, so the briefing stopped. Ollama and the model are there; a small model often does this. A larger model, or one of the models on the internet (see the README), does better."
				}
				if n := reps[0].Notes; len(n) > 0 {
					b.Stopped += " (" + n[0] + ")"
				}
				break
			}
			continue
		}
		for _, r := range reps {
			r.Save(env)
			it.Opinions = append(it.Opinions, Opinion{Model: r.Model, Verdict: r.Verdict, Why: r.Why, Record: r.ID, Lookups: len(r.Steps), Planted: r.Planted != ""})
			it.Owner = r.Owner
		}
		it.Group = group(it.Opinions)
		b.Items = append(b.Items, it)
	}
	return b
}

// modelReplied reports whether a model replied at all, even if whitehat could act
// on none of its replies.
func modelReplied(reps []*investigate.Report) bool {
	for _, r := range reps {
		if len(r.Refused) > 0 {
			return true
		}
	}
	return false
}

// Save writes the briefing to the environment folder.
func (b *Briefing) Save(env string) (string, error) {
	dir := filepath.Join(env, Dir)
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	j, _ := json.MarshalIndent(b, "", "  ")
	p := filepath.Join(dir, b.At.UTC().Format("2006-01-02T1504Z")+"-"+b.ID+".json")
	return p, safefile.Write(p, append(j, '\n'), 0o640)
}

// Load returns the kept briefings, oldest first. A file that cannot be read
// is skipped.
func Load(env string) []Briefing {
	files, _ := filepath.Glob(filepath.Join(env, Dir, "*.json"))
	sort.Strings(files) // a name begins with its time
	var out []Briefing
	for _, f := range files {
		if st, err := os.Stat(f); err != nil || st.Size() > 1<<20 {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var b Briefing
		if json.Unmarshal(raw, &b) == nil && !b.At.IsZero() {
			out = append(out, b)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}

// Newest returns the newest kept briefing that looked into something, or nil.
func Newest(env string) *Briefing {
	all := Load(env)
	for i := len(all) - 1; i >= 0; i-- {
		if len(all[i].Items) > 0 {
			return &all[i]
		}
	}
	return nil
}

// Groups are the three parts of a briefing, in reading order.
var Groups = []struct{ ID, Title, Lead string }{
	{"look", "Look at these first", "A model finds them suspicious, two models disagree, or their text looks written to mislead a model."},
	{"open", "Not settled", "No model gave an opinion that could be used, or it was not sure."},
	{"expected", "Probably expected", "Every opinion says this is a normal part of the system or something you installed."},
}

// In returns the items of one group.
func (b *Briefing) In(group string) []Item {
	var out []Item
	for _, it := range b.Items {
		if it.Group == group {
			out = append(out, it)
		}
	}
	return out
}

// VerdictWords says a verdict the way the rest of whitehat does.
var VerdictWords = map[string]string{"expected": "probably expected", "suspicious": "suspicious", "unsure": "not sure"}

// Says is one opinion in words.
func (o Opinion) Says() string {
	if o.Why == "" {
		return "no opinion that could be used"
	}
	return VerdictWords[o.Verdict]
}

// Note is the line under an item's opinions, or "".
func (it Item) Note() string {
	var notes []string
	if len(it.Opinions) == 2 {
		a, b := it.Opinions[0], it.Opinions[1]
		switch {
		case a.Why == "" && b.Why == "":
		case a.Why == "" || b.Why == "":
			notes = append(notes, "Only one model gave an opinion that could be used, so there is no second opinion.")
		case a.Verdict == b.Verdict:
			notes = append(notes, "The two models agree. That is still an opinion and not proof.")
		default:
			notes = append(notes, "The two models DISAGREE, so treat this as not settled.")
		}
	}
	for _, o := range it.Opinions {
		if o.Planted {
			notes = append(notes, "Text in this finding looks written to mislead a model. Nobody does that for a good reason, so look at it yourself.")
			break
		}
	}
	if it.Group == "expected" && (it.Severity == "critical" || it.Severity == "high") {
		notes = append(notes, "whitehat rates this finding "+it.Severity+". Treat it as open until you have checked it yourself.")
	}
	if o := it.Owner; o != nil {
		answer := "expected"
		if o.Verdict == "unexpected" {
			answer = "not expected"
		}
		notes = append(notes, "You marked this "+answer+" on "+o.At.UTC().Format("2006-01-02")+", and the evidence has changed since.")
	}
	if it.Fixable {
		notes = append(notes, "whitehat has a built-in fix for this (\"Fix this\" on the finding).")
	}
	return strings.Join(notes, " ")
}

// Summary is the briefing in one or two sentences.
func (b *Briefing) Summary() string {
	who := "The model " + strings.Join(b.Models, " and the model ")
	if len(b.Models) == 2 {
		who = "The models " + b.Models[0] + " and " + b.Models[1] + ", separately,"
	}
	s := fmt.Sprintf("%s looked into %s that you had not been briefed on: %d to look at first, %d not settled, %d probably expected.",
		who, plural(len(b.Items), "finding", "findings"), len(b.In("look")), len(b.In("open")), len(b.In("expected")))
	if b.Waiting > 0 {
		s += " " + plural(b.Waiting, "more waits", "more wait") + " for the next briefing."
	}
	if b.Answered > 0 {
		s += " " + plural(b.Answered, "finding you have already answered was", "findings you have already answered were") + " left out."
	}
	if b.Stopped != "" {
		s += " " + b.Stopped
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Text is the briefing for a terminal.
func (b *Briefing) Text() string {
	var s strings.Builder
	fmt.Fprintf(&s, "Briefing of %s, about the assessment of %s\n\n%s\n", b.At.UTC().Format("2006-01-02 15:04 UTC"), b.Assessment.UTC().Format("2006-01-02 15:04 UTC"), b.Summary())
	for _, g := range Groups {
		items := b.In(g.ID)
		if len(items) == 0 {
			continue
		}
		fmt.Fprintf(&s, "\n%s\n%s\n", strings.ToUpper(g.Title), g.Lead)
		for _, it := range items {
			isNew := ""
			if it.New {
				isNew = ", new"
			}
			fmt.Fprintf(&s, "\n  [%s%s] %s: %s\n      finding %s\n", it.Severity, isNew, it.Host, it.Title, it.Key)
			for _, o := range it.Opinions {
				fmt.Fprintf(&s, "    %s: %s", o.Model, o.Says())
				if o.Why != "" {
					s.WriteString(". " + o.Why)
				}
				s.WriteString("\n")
			}
			if n := it.Note(); n != "" {
				s.WriteString("    " + n + "\n")
			}
		}
	}
	s.WriteString("\nNothing on any host was touched and nothing was changed: every finding stays open and the score is as it was. " +
		"These are opinions of a model; whitehat checked only that the names and numbers in them occur in what the model looked up. " +
		"The lookups behind each are kept under " + investigate.Dir + "/. To answer a finding yourself, use \"I expect this\" or \"I do not expect this\" on it, or whitehat decisions.\n")
	return s.String()
}
