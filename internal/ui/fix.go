package ui

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"whitehat/internal/charter"
	"whitehat/internal/decide"
	"whitehat/internal/decoy"
	"whitehat/internal/fix"
	"whitehat/internal/investigate"
	"whitehat/internal/isolate"
	"whitehat/internal/report"
)

// The Fix buttons. Each finding on the page can carry one of two:
//   - "Fix this", when the finding names built-in fixes (internal/remediate);
//   - "Suggest a fix", when it names none and a local model is configured:
//     the model picks one of whitehat's built-in fixes from a list.
//
// With a local model each finding also carries "Investigate", which changes
// nothing: the model looks things up in the collected inventories and gives
// an opinion. If it names a built-in fix and that choice passes every check,
// the result carries a button to apply it, which works like a suggestion's.
//
// Every finding also carries "I expect this" and "I do not expect this".
// Those record the person's own answer (internal/decide) and change nothing
// else, so they take one press.
//
// For a fix, the first press only shows what would happen, and a second
// press is needed. The work itself is done by "whitehat fix", started with a
// fixed argument list: the finding's key (checked against a strict pattern)
// or a proposal's ID and hash. On this computer that program is started
// elevated, so Windows asks too; for another host it runs here and uses the
// person's own SSH access, if the charter allows that. Either way it runs in
// the background and the page shows its progress (see progress.go).

// localHost names the charter host that this computer is.
func (s *Server) localHost() string {
	c, err := charter.Load(filepath.Join(s.Env, "CHARTER.md"))
	if err != nil {
		return ""
	}
	return fix.LocalHost(s.Env, c, s.now())
}

func (s *Server) elevate(args []string) error {
	if s.Elevate != nil {
		return s.Elevate(args)
	}
	return isolate.Elevate(s.Exe, args)
}

// elevateWait is elevate for a fix: the function it returns waits until the
// elevated program has ended. It is nil when there is nothing to wait for.
func (s *Server) elevateWait(args []string) (func(), error) {
	if s.Elevate != nil {
		return nil, s.Elevate(args)
	}
	return isolate.ElevateWait(s.Exe, args)
}

// fixPress handles the four kinds of press. It reports false for an address
// that is none of them.
func (s *Server) fixPress(ctx context.Context, id string, res *report.ActionResult) bool {
	verb, rest, _ := strings.Cut(id, "/")
	switch verb {
	case "fix", "fix-go":
		if !fix.ValidKey(rest) {
			return false
		}
		res.Title = "Fix a finding"
		p, err := fix.For(s.Env, rest, s.localHost())
		if err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return true
		}
		res.Title = "Fix: " + p.Finding.Title
		switch {
		case p.DecoyList && p.Blocked == "":
			s.decoyLook(p, res)
		case p.Blocked != "":
			res.Output, res.Refused = p.Describe(), true
			if p.NoFix && s.Draft != nil {
				res.Output += "\nOr press \"Suggest a fix\" on the finding: the local model picks one of whitehat's built-in fixes, and you approve it before anything runs."
			}
		case verb == "fix":
			res.Output = p.Describe() + "\nNothing has been done yet."
			res.Confirm = &report.Action{ID: "fix-go/" + rest, Label: "Yes, do this on " + p.Host.Name, Hint: howItRuns(p)}
		default:
			s.start(runAtFor(p), p.Host.Name, p.Finding.Title, rest, p.Minutes(), []string{"fix", "-env", s.Env, "-key", rest, "-yes"}, res)
		}
		return true

	case "decoy-go":
		sum, key, _ := strings.Cut(rest, "/")
		if !sumRe.MatchString(sum) || !fix.ValidKey(key) {
			return false
		}
		res.Title = "Keep the decoy list"
		p, err := fix.For(s.Env, key, s.localHost())
		switch {
		case err != nil:
			res.Output, res.Failed = sentence(err.Error()), true
		case !p.DecoyList || p.Blocked != "":
			res.Output, res.Refused = "This is not a decoy list whitehat can keep from this page. "+p.Blocked, true
		default:
			s.start(atElevated, p.Host.Name, p.Finding.Title, key, 0, []string{"fix", "-env", s.Env, "-key", key, "-sha", sum, "-yes"}, res)
		}
		return true

	case "propose":
		if !fix.ValidKey(rest) {
			return false
		}
		res.Title = "Suggest a fix"
		if s.Draft == nil {
			res.Output, res.Refused = "No local model is configured, so there is nothing to suggest with. Start the page with -model <name>.", true
			return true
		}
		if !s.busy.TryLock() {
			res.Output, res.Failed = "Another action is still running. Wait for it to finish, then try again.", true
			return true
		}
		defer s.busy.Unlock()
		ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
		defer cancel()
		pr, p, err := s.Draft(ctx, rest, s.localHost())
		if p != nil {
			res.Title = "Suggest a fix: " + p.Finding.Title
		}
		if err != nil {
			res.Output, res.Refused = sentence(err.Error()), true
			return true
		}
		s.propMu.Lock()
		if s.proposals == nil {
			s.proposals = map[string]*fix.Proposal{}
		}
		s.proposals[pr.ID] = pr
		s.propMu.Unlock()
		res.Output = pr.Describe(p)
		res.Confirm = &report.Action{ID: "propose-go/" + pr.ID, Label: "Apply this built-in fix on " + p.Host.Name, Hint: howItRuns(p)}
		return true

	case "investigate":
		if !fix.ValidKey(rest) {
			return false
		}
		res.Title = "Investigate a finding"
		if s.Investigate == nil {
			res.Output, res.Refused = "No local model is configured, so there is nothing to investigate with. Start the page with -model <name>.", true
			return true
		}
		if !s.busy.TryLock() {
			res.Output, res.Failed = "Another action is still running. Wait for it to finish, then try again.", true
			return true
		}
		defer s.busy.Unlock()
		ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		defer cancel()
		text, pr, p, err := s.Investigate(ctx, rest, s.localHost())
		if p != nil {
			res.Title = "Investigate: " + p.Finding.Title
		}
		if err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return true
		}
		res.Output = text
		if pr != nil {
			s.propMu.Lock()
			if s.proposals == nil {
				s.proposals = map[string]*fix.Proposal{}
			}
			s.proposals[pr.ID] = pr
			s.propMu.Unlock()
			res.Confirm = &report.Action{ID: "propose-go/" + pr.ID, Label: "Apply this built-in fix on " + p.Host.Name, Hint: howItRuns(p)}
		}
		return true

	case "propose-go":
		s.propMu.Lock()
		pr := s.proposals[rest]
		delete(s.proposals, rest) // one approval, one run
		s.propMu.Unlock()
		if pr == nil {
			return false
		}
		res.Title = "Apply a suggested fix"
		p, err := fix.For(s.Env, pr.Key, s.localHost())
		if err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return true
		}
		s.start(runAtFor(p), p.Host.Name, p.Finding.Title, pr.Key, 0, []string{"fix", "-env", s.Env, "-proposal", pr.ID, "-sha", pr.SHA256, "-yes"}, res)
		return true
	}
	return false
}

// sumRe is a SHA-256 as hex, the only part of a decoy list that travels in an
// address.
var sumRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// decoyList is the decoy list of this computer, as "whitehat fix" reads it.
func (s *Server) decoyList() string {
	if s.DecoyList != "" {
		return s.DecoyList
	}
	return decoy.ListPath()
}

// decoyLook shows the decoy list in plain words, for the person to say
// whether they set those decoys up. The button carries the SHA-256 of what
// was shown, so the list is kept only while it is still exactly that.
func (s *Server) decoyLook(p *fix.Plan, res *report.ActionResult) {
	recs, sum, err := decoy.Shown(s.decoyList())
	switch {
	case err != nil:
		res.Output, res.Failed = "whitehat could not read the decoy list: "+err.Error()+"\nLeave it as it is; something may have changed it.", true
		return
	case sum == "":
		res.Output = "There is no decoy list on this computer any more, so there is nothing to look over. whitehat checks again the next time it reads " + p.Host.Name + "."
		return
	}
	var b strings.Builder
	b.WriteString("whitehat keeps a list of the decoys set up on this computer: bait files and accounts that nothing should ever touch. " +
		"An older version kept the list where any program running as you could change it, so whitehat asks you once whether it is still yours.\n\nThe list holds:\n")
	if len(recs) == 0 {
		b.WriteString("  nothing (it is empty)\n")
	}
	for _, l := range decoy.Describe(recs) {
		b.WriteString("  - " + l + "\n")
	}
	b.WriteString("\nDid you set these up? Then press the button: whitehat keeps exactly this list, where only administrators can change it.\n" +
		"If you did not, press nothing and leave the list as it is: something on this computer changed it, and it is evidence.")
	res.Output = b.String()
	res.Confirm = &report.Action{ID: "decoy-go/" + sum + "/" + p.Finding.Key, Label: "Yes, I set these up",
		Hint: "Windows will ask for administrator approval. If the list changes before then, nothing is changed."}
}

// decidePress records the person's own answer about a finding: rest is
// "expected/<key>" or "unexpected/<key>". It changes nothing but the list of
// decisions in the environment folder, so one press is enough; the answer
// can be changed by pressing the other button.
func (s *Server) decidePress(rest, note string, res *report.ActionResult) bool {
	verdict, key, _ := strings.Cut(rest, "/")
	if !decide.ValidVerdict(verdict) || !fix.ValidKey(key) {
		return false
	}
	res.Title = "Remember your answer"
	asked, left := "", 0
	if qs, _, err := report.Questions(s.Env, s.now(), 0); err == nil {
		for _, q := range qs {
			if q.Key == key {
				asked = q.Ask
			} else {
				left++
			}
		}
	}
	d, err := investigate.Decide(s.Env, key, verdict, note, asked, s.now())
	if err != nil {
		res.Output, res.Failed = sentence(err.Error()), true
		return true
	}
	answer := "you expect this"
	if d.Verdict == "unexpected" {
		answer = "you do not expect this"
	}
	res.Title = "Remembered: " + d.Title
	res.Output = "whitehat will remember that " + answer + " on " + d.Host + ".\n" +
		report.Effect(s.Env, d.Key, s.now()) + " Your answer is shown on the finding and to the model the next time it looks into " + d.Host + ".\n"
	if n := len(d.Opinions); n > 0 {
		res.Output += fmt.Sprintf("The lookups of %d investigation(s) of this finding were kept with it, so it can serve as a training example later.\n", n)
	}
	if asked != "" {
		res.Output += "That answers whitehat's question: " + asked + "\n"
		if left > 0 {
			res.Output += fmt.Sprintf("%d more of its questions wait for you.\n", left)
		}
	}
	res.Output += "To take it back: whitehat decisions -env " + s.Env + " -forget " + d.ID
	return true
}

// sentence starts a message with a capital letter. Go's errors begin in lower
// case so they can be joined into other messages; on the page an error that
// stands alone is a sentence.
func sentence(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 || r == utf8.RuneError {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

func howItRuns(p *fix.Plan) string {
	if p.AsYou {
		return "This runs as you and takes a few minutes; this page shows how far it is, and closing the page does not stop it. Every change is logged in this environment folder."
	}
	if p.Local {
		return "Windows will ask for administrator approval. Every change is logged in this environment folder."
	}
	long := ""
	if m := p.Minutes(); m > 7 {
		long = fmt.Sprintf(" It installs updates, which can take up to %d minutes; this page waits for it, and closing the page does not stop it.", m)
	}
	return "This runs on " + p.Host.Name + " over your SSH access to " + p.Dest + "; no Windows prompt appears there." + long + " Every change is logged in this environment folder."
}
