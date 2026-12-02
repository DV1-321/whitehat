package ui

import (
	"context"
	"sort"
	"strings"
	"time"
	"unicode"

	"whitehat/internal/llm"
	"whitehat/internal/report"
)

// Finding an action from typed words.
//
// What the person types is only ever compared with the fixed list of buttons;
// it never reaches a command line. The answer is a few of those same buttons,
// and the person still presses one. Two ways of matching:
//   - words: a small score over each button's label, hint and extra words
//     below. Always available, nothing leaves this process;
//   - a local Ollama model, when "whitehat ui -model <name>" was given. The
//     typed text goes to that Ollama address and nowhere else, and the reply
//     is read only as a list of button ids (see llm.Pick). If the model is
//     unavailable or names nothing, the word match is used.

const (
	maxQuery   = 200
	maxMatches = 4
)

// words are extra search terms per button: what a person might call it.
var words = map[string]string{
	"doctor":        "health setup broken working problem diagnose install osquery missing wrong error self test",
	"assess":        "scan check audit vulnerable vulnerabilities risk refresh update findings report now analyse analyze cve patch missing safe secure status",
	"feeds":         "download kev epss cve advisories vulnerability database definitions latest internet microsoft patches",
	"feeds-status":  "kev epss age stale old fresh last downloaded when",
	"daily":         "today summary digest pdf yesterday",
	"weekly":        "week summary digest pdf",
	"monthly":       "month summary digest pdf",
	"changes":       "difference diff new software installed added removed drift history since yesterday modified",
	"hunt":          "look back slow subtle pattern intruder attacker stealth timeline week history threat",
	"decoy-status":  "decoy canary bait trap honeypot ransomware tripwire files tampered",
	"charter":       "rules hosts config configuration settings valid policy allowed",
	"trim":          "delete clean cleanup clear old logs space disk retention purge housekeeping remove files",
	"collect-help":  "inventory snapshot gather osquery ssh how commands instructions data host",
	"protect-check": "firewall antivirus defender uac smb smbv1 guest hardening baseline secure settings am i protected virus",
	"protect-fix":   "repair harden remediate turn on enable firewall antivirus defender uac smb guest fix automatically",
	"watch-status":  "monitor monitoring live alerts attack hacked intruder running realtime real time signs suspicious",
	"emergency":     "hacked attack attacked breach intruder ransomware disconnect isolate cut network offline panic kill break glass compromised",
	"reconnect":     "back online restore network undo isolate internet enable adapters",
	"stop":          "quit exit close shut down server page",
}

var stopWords = map[string]bool{}

func init() {
	for _, w := range strings.Fields("a an the is are am i my me we our to of on in it its this that do does did can could would should how what when where why please want need like for and or be been with you your there any some tell show give get make let was were has have had think from at by if so not no yes just now") {
		stopWords[w] = true
	}
}

// terms splits text into lower-case words, drops filler and crude endings, so
// "protections", "protected" and "protect" meet.
func terms(s string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if stopWords[w] {
			continue
		}
		for _, suffix := range []string{"ions", "ion", "ing", "ed", "es", "s"} {
			if len(w) > len(suffix)+3 && strings.HasSuffix(w, suffix) {
				w = strings.TrimSuffix(w, suffix)
				break
			}
		}
		out = append(out, w)
	}
	return out
}

func termSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, t := range terms(s) {
		m[t] = true
	}
	return m
}

// byWords returns the best-matching buttons for a query, best first.
func byWords(query string) []report.Action {
	type scored struct {
		a     report.Action
		score int
		order int
	}
	q := terms(query)
	var hits []scored
	for i, a := range actions {
		if a.hidden {
			continue
		}
		label, extra, hint := termSet(a.Label), termSet(words[a.ID]), termSet(a.Hint)
		score := 0
		for _, t := range q {
			switch {
			case label[t]:
				score += 3
			case extra[t]:
				score += 2
			case hint[t]:
				score++
			}
		}
		if score > 0 {
			hits = append(hits, scored{a.Action, score, i})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].score > hits[j].score })
	var out []report.Action
	for _, h := range hits {
		if len(out) < maxMatches {
			out = append(out, h.a)
		}
	}
	return out
}

// find answers a typed request with a few of the page's own buttons.
func (s *Server) find(ctx context.Context, query string) *report.Search {
	query = strings.Join(strings.Fields(query), " ")
	if r := []rune(query); len(r) > maxQuery {
		query = string(r[:maxQuery])
	}
	res := &report.Search{Query: query}
	if query == "" {
		return res
	}
	if s.Suggest != nil {
		var choices []llm.Choice
		byID := map[string]report.Action{}
		for _, a := range actions {
			if !a.hidden {
				choices = append(choices, llm.Choice{ID: a.ID, Text: a.Label + ". " + a.Hint})
				byID[a.ID] = a.Action
			}
		}
		ctx, cancel := context.WithTimeout(ctx, 90*time.Second) // a model that is not loaded yet can need a minute
		ids, err := s.Suggest(ctx, query, choices)
		cancel()
		for _, id := range ids {
			if a, ok := byID[id]; ok && len(res.Matches) < maxMatches {
				res.Matches = append(res.Matches, a)
			}
		}
		switch {
		case len(res.Matches) > 0:
			res.By = "Chosen by the local model " + s.Model + " from this page's buttons. Nothing has been run."
			return res
		case err != nil:
			res.By = "The local model did not answer in time. "
		default:
			res.By = "The local model named no button. "
		}
	}
	res.Matches = byWords(query)
	if len(res.Matches) > 0 {
		res.By += "Matched by words against this page's buttons. Nothing has been run."
	}
	return res
}
