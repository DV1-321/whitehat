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
	"whitehat/internal/progress"
	"whitehat/internal/recheck"
	"whitehat/internal/remediate"
	"whitehat/internal/report"
	"whitehat/internal/wording"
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
// A built-in fix takes one press: the finding says what it does, and on this
// computer Windows asks before anything changes. A fix that removes
// something whitehat cannot put back (fix.Plan.AsksFirst), a fix a model
// picked, and the decoy list are shown first and take a second press. The work itself is
// done by "whitehat fix", started with a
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

// fixPress handles the kinds of press that carry a name behind a slash. It reports false for an address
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
		case verb == "fix" && p.AsksFirst():
			res.Output = p.Describe() + "\nNothing has been done yet."
			res.Confirm = &report.Action{ID: "fix-go/" + rest, Label: "Yes, do this on " + p.Host.Name, Hint: howItRuns(p)}
		default:
			// One press: a built-in fix is a fixed command that checks the
			// computer before it acts, and the finding says what it does. On
			// this computer Windows' own prompt is the question that is left.
			s.start(runAtFor(p), p.Host.Name, p.Finding.Title, rest, p.Minutes(), []string{"fix", "-env", s.Env, "-key", rest, "-yes"}, res)
		}
		return true

	case "undo":
		// Taking back a fix whitehat made: one press, and on this computer
		// Windows' own prompt. rest names the fix by its place in the log.
		if !fix.ValidMade(rest) {
			return false
		}
		res.Title = "Take a fix back"
		p, err := fix.ForMade(s.Env, rest, s.localHost())
		if err != nil {
			res.Output, res.Refused = sentence(err.Error()), true
			return true
		}
		res.Title = "Take back: " + p.Finding.Title
		if p.Blocked != "" {
			res.Output, res.Refused = sentence(p.Blocked), true
			return true
		}
		s.start(runAtFor(p), p.Host.Name, p.Finding.Title, progress.UndoKey(rest), p.Minutes(), []string{"fix", "-env", s.Env, "-undo", "-id", rest}, res)
		return true

	case "fix-all":
		if rest != "go" {
			return false
		}
		res.Title = "Fix everything whitehat can"
		s.fixAll(res)
		return true

	case "reread":
		// Reading another host again: the same read-only collection a person
		// starts with "whitehat recheck -host", over their own SSH access.
		if !hostRe.MatchString(rest) {
			return false
		}
		res.Title = "Read " + rest + " again"
		s.reread(rest, res)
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
			// Another host's list is kept by the whitehat installed there,
			// which this starts over the person's SSH access.
			s.start(runAtFor(p), p.Host.Name, p.Finding.Title, key, 0, []string{"fix", "-env", s.Env, "-key", key, "-sha", sum, "-yes"}, res)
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

// hostRe is what a host's name in an address may look like; the charter then
// says whether there is such a host.
var hostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// reread starts "whitehat recheck -host" for another Windows host of the
// charter, in the background. The note of the check (internal/recheck) is
// what the page shows while it runs and when it is done.
func (s *Server) reread(name string, res *report.ActionResult) {
	c, err := charter.Load(filepath.Join(s.Env, "CHARTER.md"))
	if err != nil {
		res.Output, res.Failed = sentence(err.Error()), true
		return
	}
	h, ok := c.Host(name)
	switch {
	case !ok:
		res.Output, res.Refused = name+" is not one of the hosts in the charter.", true
		return
	case h.Name == s.localHost():
		s.recheck(res)
		return
	case h.Collector != "osquery" || h.OS != "windows" || !remediate.ValidDest(h.SSH):
		res.Output, res.Refused = "whitehat can read another host again from here only when it is a Windows computer with collector osquery and an ssh value in the charter, and "+h.Name+" is not. Collect from it as you usually do, then press \"Re-assess now\".", true
		return
	}
	now := s.now()
	if st, ok := recheck.Load(s.Env); ok && st.Running(now) {
		res.Output, res.Reload = st.Text(), recheckReload
		return
	}
	if why, busy := s.fixRunning(); busy {
		res.Output, res.Failed = why, true
		return
	}
	if !s.busy.TryLock() {
		res.Output, res.Failed = "Another action is still running. Wait for it to finish, then try again.", true
		return
	}
	// The page says at once that the check runs; the program then keeps the
	// note itself.
	if err := recheck.Save(s.Env, recheck.Status{Started: now, Host: h.Name, Why: "you asked"}); err != nil {
		s.busy.Unlock()
		res.Output, res.Failed = sentence(err.Error()), true
		return
	}
	res.Redirect = true
	s.background(func() {
		defer s.busy.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), recheck.Limit)
		defer cancel()
		s.exec(ctx, []string{"recheck", "-env", s.Env, "-data", s.Data, "-host", h.Name})
		// A program that broke off before it could say so leaves the note
		// running; end it here, so the page does not wait for nothing.
		if st, ok := recheck.Load(s.Env); ok && st.Host == h.Name && st.Ended.IsZero() {
			st.Ended, st.Error = s.now(), "The reading stopped before it said how it went."
			recheck.Save(s.Env, st)
		}
	})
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
	var recs []decoy.Record
	var sum string
	var err error
	where, hint := "this computer", wording.In("Windows will ask for administrator approval. If the list changes before then, nothing is changed.")
	if p.Local {
		recs, sum, err = decoy.Shown(s.decoyList())
	} else {
		// Read over the person's own SSH access; nothing is changed there.
		where, hint = p.Host.Name, "The whitehat installed on "+p.Host.Name+" keeps it, over your SSH access. If the list changes before then, nothing is changed."
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		var out string
		if out, err = s.remote(p.Dest)(ctx, decoy.RemoteShow, ""); err == nil {
			recs, sum, err = decoy.RemoteShown(p.Host.Name, out)
		}
	}
	switch {
	case err != nil:
		res.Output, res.Failed = "whitehat could not read the decoy list: "+err.Error()+"\nLeave it as it is; something may have changed it.", true
		return
	case sum == "":
		res.Output = "There is no decoy list on " + where + " any more, so there is nothing to look over. whitehat checks again the next time it reads " + p.Host.Name + "."
		return
	}
	var b strings.Builder
	b.WriteString("whitehat keeps a list of the decoys set up on " + where + ": bait files and accounts that nothing should ever touch. " +
		"An older version kept the list where any program running as you could change it, so whitehat asks you once whether it is still yours.\n\nThe list holds:\n")
	if len(recs) == 0 {
		b.WriteString("  nothing (it is empty)\n")
	}
	for _, l := range decoy.Describe(recs) {
		b.WriteString("  - " + l + "\n")
	}
	b.WriteString("\nDid you set these up? Then press the button: whitehat keeps exactly this list, where only administrators can change it.\n" +
		"If you did not, press nothing and leave the list as it is: something on " + where + " changed it, and it is evidence.")
	res.Output = b.String()
	res.Confirm = &report.Action{ID: "decoy-go/" + sum + "/" + p.Finding.Key, Label: "Yes, I set these up", Hint: hint}
}

// remote is the SSH access another host's decoy list is read over.
func (s *Server) remote(dest string) remediate.Runner {
	if s.Remote != nil {
		return s.Remote(dest)
	}
	return remediate.SSH(dest)
}

// decidePress records the person's own answer about a finding: rest is
// "expected/<key>" or "unexpected/<key>". It changes nothing but the list of
// decisions in the environment folder, so one press is enough; the answer
// can be changed by pressing the other button.
func (s *Server) decidePress(rest, note string, res *report.ActionResult) bool {
	verdict, key, _ := strings.Cut(rest, "/")
	if verdict == "always" && fix.ValidKey(key) {
		// "Always expect this here": offered after several answers in a row.
		res.Title = "Remember your answer"
		if ok, why := report.Always(s.Env, key, s.now()); !ok {
			res.Output, res.Failed = "whitehat did not keep that: "+why+".", true
			return true
		}
		d, err := investigate.DecideAlways(s.Env, key, note, s.now())
		if err != nil {
			res.Output, res.Failed = sentence(err.Error()), true
			return true
		}
		res.Title = "Remembered: " + d.Title
		res.Output = "whitehat will remember that you always expect this on " + d.Host + ".\n" + report.Effect(s.Env, d.Key, s.now()) +
			"\nTo take it back, press \"I do not expect this after all\" on the finding.\n"
		if d.Pending {
			res.Confirm = &confirmAnswers
		}
		return true
	}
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
		res.Output += fmt.Sprintf("The lookups of %s of this finding were kept with it, so it can serve as a training example later.\n", wording.Count(n, "investigation", "investigations"))
	}
	if asked != "" {
		res.Output += "That answers whitehat's question: " + asked + "\n"
		if left > 0 {
			res.Output += fmt.Sprintf("%d more of its questions wait for you.\n", left)
		}
	}
	res.Output += "To take it back: whitehat decisions -env " + wording.Arg(s.Env) + " -forget " + d.ID
	if d.Pending {
		res.Confirm = &confirmAnswers
	}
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
		return wording.In("Windows will ask for administrator approval. Every change is logged in this environment folder.")
	}
	long := ""
	if m := p.Minutes(); m > 7 {
		long = fmt.Sprintf(" It installs updates, which can take up to %d minutes; this page waits for it, and closing the page does not stop it.", m)
	}
	return "This runs on " + p.Host.Name + " over your SSH access to " + p.Dest + wording.In("; no Windows prompt appears there.") + long + " Every change is logged in this environment folder."
}
