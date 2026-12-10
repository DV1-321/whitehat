package ui

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"whitehat/internal/charter"
	"whitehat/internal/decide"
	"whitehat/internal/fix"
	"whitehat/internal/investigate"
	"whitehat/internal/isolate"
	"whitehat/internal/report"
)

// The Fix buttons. Each finding on the page can carry one of two:
//   - "Fix this", when the finding names built-in fixes (internal/remediate);
//   - "Draft a fix", when it names none and a local model is configured.
//
// With a local model each finding also carries "Investigate", which changes
// nothing: the model looks things up in the collected inventories and gives
// an opinion. If it names a built-in fix and that choice passes every check,
// the result carries a button to apply it, which works like a draft's.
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
// person's own SSH access, if the charter allows that.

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

// start runs "whitehat fix" with args: elevated in its own window when it
// changes this computer, here when it reaches another host over SSH.
func (s *Server) start(ctx context.Context, local bool, host string, minutes int, args []string, res *report.ActionResult) {
	if local {
		if err := s.elevate(append(args, "-pause")); err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return
		}
		res.Output = "Approve the Windows prompt. A window will show what was done.\n" +
			"whitehat then reads " + host + " again and assesses, which takes a few minutes. This page loads again by itself until that is done.\n" +
			"A finding whose fix worked leaves the list and the score; one that is still there stays, and the page says so."
		res.Reload = 20
		return
	}
	if !s.busy.TryLock() {
		res.Output, res.Failed = "Another action is still running. Wait for it to finish, then try again.", true
		return
	}
	defer s.busy.Unlock()
	// Ten minutes, or what the fix itself is allowed and the reading of the
	// host afterwards. A fix that installs updates is not cut off because the
	// page was closed: half an installation is worse than a late answer.
	limit := 10 * time.Minute
	if minutes > 7 {
		limit = time.Duration(minutes+10) * time.Minute
		ctx = context.WithoutCancel(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out, err := s.exec(ctx, args)
	res.Output = out
	if err != nil {
		res.Failed = true
		res.Output += "\n" + err.Error()
	}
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
		case p.Blocked != "":
			res.Output, res.Refused = p.Describe(), true
			if p.NoFix && s.Draft != nil {
				res.Output += "\nOr press \"Draft a fix\" on the finding to ask the local model for a command you can read first."
			}
		case verb == "fix":
			res.Output = p.Describe() + "\nNothing has been done yet."
			res.Confirm = &report.Action{ID: "fix-go/" + rest, Label: "Yes, do this on " + p.Host.Name, Hint: howItRuns(p)}
		default:
			s.start(ctx, p.Local, p.Host.Name, p.Minutes(), []string{"fix", "-env", s.Env, "-key", rest, "-yes"}, res)
		}
		return true

	case "propose":
		if !fix.ValidKey(rest) {
			return false
		}
		res.Title = "Draft a fix"
		if s.Draft == nil {
			res.Output, res.Refused = "No local model is configured, so there is nothing to draft with. Start the page with -model <name>.", true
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
			res.Title = "Draft a fix: " + p.Finding.Title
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
		res.Confirm = &report.Action{ID: "propose-go/" + pr.ID, Label: "I have read it. Run this command on " + p.Host.Name, Hint: howItRuns(p)}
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
		res.Title = "Run a drafted fix"
		if pr.Kind != "" {
			res.Title = "Apply a suggested fix"
		}
		p, err := fix.For(s.Env, pr.Key, s.localHost())
		if err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return true
		}
		s.start(ctx, p.Local, p.Host.Name, 0, []string{"fix", "-env", s.Env, "-proposal", pr.ID, "-sha", pr.SHA256, "-yes"}, res)
		return true
	}
	return false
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
	if p.Local {
		return "Windows will ask for administrator approval. Every change is logged in this environment folder."
	}
	long := ""
	if m := p.Minutes(); m > 7 {
		long = fmt.Sprintf(" It installs updates, which can take up to %d minutes; this page waits for it, and closing the page does not stop it.", m)
	}
	return "This runs on " + p.Host.Name + " over your SSH access to " + p.Dest + "; no Windows prompt appears there." + long + " Every change is logged in this environment folder."
}
