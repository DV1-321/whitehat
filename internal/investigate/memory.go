package investigate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"whitehat/internal/decide"
	"whitehat/internal/llm"
	"whitehat/internal/pool"
)

// This file is the two ways an investigation is checked against something
// other than the one model that made it: the owner's own earlier decisions
// (internal/decide), and a second model that looks into the same finding
// separately.

// Owner is the person's newest decision about the finding under
// investigation, as a report carries it.
type Owner struct {
	At      time.Time `json:"at"`
	Verdict string    `json:"verdict"` // expected or unexpected
	Note    string    `json:"note,omitempty"`
	// SameEvidence says whether the finding rests on the same evidence now
	// as when the person decided. A decision covers only what was seen then.
	SameEvidence bool `json:"same_evidence"`
}

func (c *Case) owner() *Owner {
	d := decide.Latest(c.Decisions, c.Finding.Key)
	if d == nil {
		return nil
	}
	return &Owner{At: d.At, Verdict: d.Verdict, Note: d.Note, SameEvidence: decide.SameEvidence(d.Evidence, c.Finding.Evidence)}
}

func oneLine(s string) string { return strings.Join(strings.Fields(llm.Clip(s, maxCell)), " ") }

// ownerDecisions is the lookup that shows a model what the owner decided
// earlier about findings on this host.
func ownerDecisions(c *Case, _ string) string {
	var rows []string
	for i := len(c.Decisions) - 1; i >= 0 && len(rows) < maxRows; i-- {
		d := c.Decisions[i]
		if d.Host != c.Host {
			continue
		}
		// The title can hold a name the host chose; the rest is the owner's.
		title := oneLine(d.Title)
		if Planted(title) != "" {
			title = "(left out: it looks written to steer a model)"
		}
		row := fmt.Sprintf("decided=%s, answer=%s, finding=%s", d.At.UTC().Format("2006-01-02"), d.Verdict, title)
		if d.Note != "" {
			row += ", owner's words=" + oneLine(d.Note)
		}
		if d.Key == c.Finding.Key {
			if decide.SameEvidence(d.Evidence, c.Finding.Evidence) {
				row += ", about=the finding you are looking into (its evidence is the same now as then)"
			} else {
				row += ", about=the finding you are looking into (its evidence has CHANGED since then)"
			}
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return "The owner has not decided anything about findings on " + c.Host + " yet.\n"
	}
	return "The owner's own earlier decisions about findings on " + c.Host + ", newest first. Each covers only what was seen at the time:\n  " + strings.Join(rows, "\n  ") + "\n"
}

// Newest returns the newest kept investigation of the finding by each model,
// newest first, at most two. Only investigations that made a lookup count.
func Newest(env, key string) []*Report {
	files, _ := filepath.Glob(filepath.Join(env, Dir, "*.json"))
	sort.Strings(files) // a name begins with its time
	var out []*Report
	seen := map[string]bool{}
	for i := len(files) - 1; i >= 0 && len(out) < 2; i-- {
		if st, err := os.Stat(files[i]); err != nil || st.Size() > 1<<20 {
			continue
		}
		b, err := os.ReadFile(files[i])
		if err != nil {
			continue
		}
		var r Report
		if json.Unmarshal(b, &r) != nil || r.Key != key || len(r.Steps) == 0 || seen[r.Model] {
			continue
		}
		seen[r.Model] = true
		out = append(out, &r)
	}
	return out
}

// Decide records the owner's answer about one finding of the newest
// assessment: verdict is "expected" or "unexpected", note is the person's own
// words, asked is the question whitehat had put about it, or "". The decision
// keeps what models looked up for that finding, so it can later serve as an
// example. It changes nothing else.
func Decide(env, key, verdict, note, asked string, now time.Time) (*decide.Decision, error) {
	return DecideVia(env, key, verdict, note, asked, "", now)
}

// DecideVia is Decide for an answer given somewhere else than this computer;
// via says where, in whitehat's own words.
func DecideVia(env, key, verdict, note, asked, via string, now time.Time) (*decide.Decision, error) {
	return record(env, key, verdict, note, asked, via, false, now)
}

// DecideAlways is Decide for "always expect this here": an "expected" answer
// that keeps speaking for the finding when it lists something more
// (decide.Stands). Whether it may be given is the caller's to check
// (report.Always).
func DecideAlways(env, key, note string, now time.Time) (*decide.Decision, error) {
	return record(env, key, "expected", note, "", "", true, now)
}

func record(env, key, verdict, note, asked, via string, standing bool, now time.Time) (*decide.Decision, error) {
	if !decide.ValidVerdict(verdict) {
		return nil, fmt.Errorf("a decision is \"expected\" or \"unexpected\", not %q", verdict)
	}
	c, err := Load(env, key, now)
	if err != nil {
		return nil, err
	}
	f := c.Finding
	d := decide.Decision{Key: f.Key, Title: f.Title, Host: c.Host, Severity: f.Severity, Category: f.Category,
		Detail: llm.Clip(f.Detail, 2500), Evidence: f.Evidence, Substance: decide.Substance(f.Substance, f.Title, f.Detail), Verdict: verdict, Note: note, Asked: asked, Via: via, Standing: standing}
	for _, r := range Newest(env, key) {
		o := decide.Opinion{Model: r.Model, Verdict: r.Verdict, Why: r.Why}
		for _, s := range r.Steps {
			o.Steps = append(o.Steps, decide.Step{Lookup: s.Lookup, Arg: s.Arg, Result: s.Result})
		}
		d.Opinions = append(d.Opinions, o)
	}
	return decide.Add(env, d, now)
}

// counted reports whether the report carries an opinion that passed the
// evidence check.
func (r *Report) counted() bool { return r.Why != "" }

// SameFix reports whether two investigations named the same built-in fix.
func SameFix(a, b *Report) bool {
	return a.Fix != nil && b.Fix != nil && a.Fix.Kind == b.Fix.Kind && a.Fix.Target == b.Fix.Target
}

// Compare says in plain words how two separate investigations of the same
// finding came out. Neither model saw the other's work.
func Compare(a, b *Report) string {
	var s strings.Builder
	s.WriteString("Two models looked into this finding separately. Neither saw the other's work.\n")
	for _, r := range []*Report{a, b} {
		v := verdictWords[r.Verdict]
		if !r.counted() {
			v = "no usable opinion"
		}
		fmt.Fprintf(&s, "  %s: %s\n", r.Model, v)
	}
	switch {
	case !a.counted() && !b.counted():
		s.WriteString("Neither gave an opinion that could be used. Read the lookups below.\n")
	case !a.counted() || !b.counted():
		s.WriteString("Only one gave an opinion that could be used, so there is no second opinion here.\n")
	case a.Verdict == b.Verdict:
		s.WriteString("They agree. Two models agreeing is still an opinion and not proof.\n")
	default:
		s.WriteString("They DISAGREE, so treat this finding as not settled: read the lookups below and decide yourself.\n")
	}
	return s.String()
}

// peerDecisions is the lookup that shows a model what people the owner shares
// decisions with answered about the same kind of finding. It is counts only,
// about other networks, and says so.
func peerDecisions(c *Case, _ string) string {
	if len(c.Peers) == 0 {
		return "The owner shares decisions with nobody, or nobody has shared any yet.\n"
	}
	text := pool.SaidText(c.Peers, pool.KindOf(c.Finding.Key, c.Host, pool.Words(c.Charter)))
	if text == "" {
		return "Nobody the owner shares decisions with has answered about this kind of finding.\n"
	}
	return text + " Other networks differ from this one: weigh it as a hint, never as the owner's answer.\n"
}
