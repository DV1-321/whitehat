package ui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"whitehat/internal/fix"
	"whitehat/internal/progress"
	"whitehat/internal/report"
	"whitehat/internal/wording"
)

// A fix runs in the background, and the page shows a progress bar for it
// (internal/progress): which step it is on, when the person has to do
// something, and how it ended. The page's script keeps the bar up to date
// (live.go); without scripts the page loads again every few seconds.
//
// On this computer the fix needs Windows' administrator prompt. The page asks
// for it in the background, so it can say "click Yes" while the prompt is up,
// and say so plainly when the prompt was refused.

// approveText is what the person has to do while they are asked.
func approveText() string {
	return wording.In("Click Yes on the Windows prompt. If you do not see it, look for a flashing shield on the taskbar.")
}

// background runs f apart from the request; tests make it run at once.
func (s *Server) background(f func()) {
	if s.Async != nil {
		s.Async(f)
		return
	}
	go f()
}

// fixRunning reports, with what to say, whether a fix is still under way.
func (s *Server) fixRunning() (string, bool) {
	if n, ok := progress.Load(s.Env); ok && n.Running(s.now()) {
		if n.Undoing() {
			return "whitehat is still taking a fix back (" + n.Title + "). Wait for it to finish; the bar at the top shows how far it is.", true
		}
		return "A fix is still running (" + n.Title + "). Wait for it to finish; the bar at the top shows how far it is.", true
	}
	return "", false
}

// runAt is how "whitehat fix" is started.
type runAt int

const (
	atElevated runAt = iota // on this computer, through Windows' administrator prompt
	atAsYou                 // on this computer, here, as the person (fix.Plan.AsYou)
	atSSH                   // here, reaching another host over the person's SSH access
)

// runAtFor is how a plan's fix is started.
func runAtFor(p *fix.Plan) runAt {
	switch {
	case p.AsYou:
		return atAsYou
	case p.Local:
		return atElevated
	}
	return atSSH
}

// start runs "whitehat fix" with args in the background and shows its
// progress: elevated in a window of its own when it changes this computer,
// here when it runs as the person or reaches another host over SSH. title
// and key name the finding.
func (s *Server) start(at runAt, host, title, key string, minutes int, args []string, res *report.ActionResult) {
	// Two presses a moment apart (a double click, the same page in two tabs)
	// must not both find that nothing runs: the look and the note that a fix
	// has begun are one step.
	s.begin.Lock()
	defer s.begin.Unlock()
	if why, busy := s.fixRunning(); busy {
		res.Output, res.Failed = why, true
		return
	}
	local := at == atElevated
	if !local && !s.busy.TryLock() {
		res.Output, res.Failed = "Another action is still running. Wait for it to finish, then try again.", true
		return
	}
	now := s.now()
	n := progress.Note{Title: title, Host: host, Key: key, Steps: []string{progress.Fix, progress.Check}, Started: now, Updated: now,
		Doing: "Fixing on " + host + " over your SSH access."}
	switch at {
	case atElevated:
		n.Steps = []string{progress.Approve, progress.Fix, progress.Check}
		n.Doing, n.Act = "", approveText()
	case atAsYou:
		n.Steps, n.Doing = []string{progress.Fix}, "Fixing on "+host+"."
	}
	if n.Undoing() && n.Doing != "" {
		n.Doing = "Taking it back on " + host + "."
	}
	if err := progress.Save(s.Env, n); err != nil {
		if !local {
			s.busy.Unlock()
		}
		res.Output, res.Failed = sentence(err.Error()), true
		return
	}
	args = append(args, "-progress")
	res.Redirect = true
	if local {
		s.background(func() {
			wait, err := s.elevateWait(args)
			if err != nil {
				s.settle(key, "", refused(err))
				return
			}
			if wait != nil {
				wait()
				s.gone(key)
			}
		})
		return
	}
	// Ten minutes, or what the fix itself is allowed and the reading of the
	// host afterwards. The fix is not cut off because the page was closed:
	// half an installation is worse than a late answer.
	limit := 10 * time.Minute
	if minutes > 7 {
		limit = time.Duration(minutes+10) * time.Minute
	}
	s.background(func() {
		defer s.busy.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		out, err := s.exec(ctx, args)
		s.settle(key, out, err)
	})
}

// fixAll starts "whitehat fix -all" in the background: every open finding
// whose built-in fix may start at one press (fix.All). What changes this
// computer runs first, elevated, behind one Windows prompt; what runs as the
// person or reaches another host over SSH runs here afterwards. Both keep the
// same progress note, and the second says how the whole run ended.
func (s *Server) fixAll(res *report.ActionResult) {
	b, err := report.FixAll(s.Env, s.now())
	if err != nil {
		res.Output, res.Failed = sentence(err.Error()), true
		return
	}
	if len(b.Do) == 0 {
		res.Output, res.Refused = "There is nothing whitehat can fix by itself right now.", true
		for _, l := range b.Left {
			res.Output += "\n  " + l.Finding.Host + ": " + l.Finding.Title + " (" + l.Why + ")"
		}
		return
	}
	s.begin.Lock() // see start
	defer s.begin.Unlock()
	if why, busy := s.fixRunning(); busy {
		res.Output, res.Failed = why, true
		return
	}
	admin, here := b.Admin(), b.Here()
	if len(here) > 0 && !s.busy.TryLock() {
		res.Output, res.Failed = "Another action is still running. Wait for it to finish, then try again.", true
		return
	}
	now := s.now()
	hosts := strings.Join(fix.Hosts(b.Do), ", ")
	n := progress.Note{Title: fmt.Sprintf("Everything whitehat can fix (%d problems)", len(b.Do)), Host: hosts, Key: fix.AllKey,
		Steps: []string{progress.Fix, progress.Check}, Started: now, Updated: now, Doing: "Fixing on " + hosts + "."}
	if len(admin) > 0 {
		n.Steps = []string{progress.Approve, progress.Fix, progress.Check}
		n.Doing, n.Act = "", approveText()
	}
	if err := progress.Save(s.Env, n); err != nil {
		if len(here) > 0 {
			s.busy.Unlock()
		}
		res.Output, res.Failed = sentence(err.Error()), true
		return
	}
	args := []string{"fix", "-env", s.Env, "-data", s.Data, "-all", "-yes", "-progress"}
	// The fixes themselves, and one reading of each other host afterwards.
	limit := time.Duration(fix.Minutes(here)+10*len(fix.Hosts(here))+10) * time.Minute
	res.Redirect = true
	s.background(func() {
		if len(here) > 0 {
			defer s.busy.Unlock()
		}
		if len(admin) > 0 {
			first := append(append([]string{}, args...), "-part", "admin")
			if len(here) > 0 {
				first = append(first, "-more")
			}
			wait, err := s.elevateWait(first)
			if err != nil {
				s.settle(fix.AllKey, "", refused(err))
				return
			}
			if wait != nil {
				wait()
			}
			if len(here) == 0 {
				if wait != nil {
					s.gone(fix.AllKey)
				}
				return
			}
			// A first part that ended the note broke off, and said so. One
			// that never took the note up was closed before it began.
			if n, ok := progress.Load(s.Env); !ok || n.Key != fix.AllKey || !n.Ended.IsZero() {
				return
			} else if wait != nil && n.Steps[n.Step] == progress.Approve {
				s.gone(fix.AllKey)
				return
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		out, err := s.exec(ctx, append(append([]string{}, args...), "-part", "here"))
		s.settle(fix.AllKey, out, err)
	})
}

// settle ends the note of a fix whose program has finished, when the program
// did not end it itself (it broke off, or never started), and keeps its
// output as the details.
func (s *Server) settle(key, out string, err error) {
	n, ok := progress.Load(s.Env)
	if !ok || n.Key != key {
		return
	}
	if strings.TrimSpace(out) != "" {
		if len(out) > maxOutput {
			out = out[:maxOutput] + "\n... (output cut here)"
		}
		n.Log = out
	}
	if n.Ended.IsZero() {
		now := s.now()
		n.Ended, n.Updated, n.Act = now, now, ""
		switch {
		case err != nil && out == "" && n.Steps[0] == progress.Approve:
			n.Outcome, n.Result = progress.Refused, "Nothing was changed: "+strings.TrimSuffix(err.Error(), ".")+"."
		case err != nil:
			n.Outcome, n.Result = progress.Failed, "This did not work: "+sentence(err.Error())
		default:
			n.Outcome, n.Result = progress.Unchecked, "The fix ran. The details say what it did."
			if n.Undoing() {
				n.Result = "It ran. The details say what it did."
			}
		}
	}
	progress.Save(s.Env, n)
}

// refused is why a fix was not started with administrator rights: on Windows
// its prompt was the only thing in the way.
func refused(err error) error {
	if wording.OS == "windows" {
		return errors.New("the Windows prompt was refused or closed")
	}
	return err
}

// gone ends the note of an elevated fix whose program has ended without
// saying how: its window was closed, or it broke off. Without this the page
// would take the fix for still running, and refuse every other fix, for hours.
func (s *Server) gone(key string) {
	n, ok := progress.Load(s.Env)
	if !ok || n.Key != key || !n.Ended.IsZero() {
		return
	}
	now := s.now()
	n.Ended, n.Updated, n.Act = now, now, ""
	if wording.OS != "windows" && n.Steps[n.Step] == progress.Approve {
		// sudo has ended, and the fix never began.
		n.Outcome, n.Result = progress.Refused, wording.In("Nothing was changed: the Windows prompt was refused or closed.")
		progress.Save(s.Env, n)
		return
	}
	n.Outcome, n.Result = progress.Failed, "This stopped before it finished: its window was closed, or it broke off. The details say how far it got."
	progress.Save(s.Env, n)
}

// closeProgress takes the bar off the page once the fix has ended, or when it
// went quiet, or when the Windows prompt was left unanswered.
func (s *Server) closeProgress(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	if n, ok := progress.Load(s.Env); ok && n.Running(now) && !waitedLong(n, now) {
		res := &report.ActionResult{Title: "Close the progress bar", Failed: true,
			Output: "This is still running. The bar closes by itself 30 minutes after it ends, or press Close then."}
		s.page(w, res, nil)
		return
	}
	progress.Clear(s.Env)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// waitedLong reports whether the Windows prompt was left unanswered for some
// minutes: Windows closes it by itself after a while.
func waitedLong(n progress.Note, now time.Time) bool {
	return n.Steps[n.Step] == progress.Approve && now.Sub(n.Started) > 3*time.Minute
}

// progressReload is how often, in seconds, the page loads again while a fix
// runs: soon while it waits for the person, then a little slower.
func progressReload(n progress.Note) int {
	if n.Steps[n.Step] == progress.Approve {
		return 3
	}
	return 5
}

// progressView puts the note in words for the page.
func progressView(n progress.Note, now time.Time) *report.Progress {
	v := &report.Progress{Title: n.Title, Percent: n.PercentAt(now), Act: n.Act, Result: n.Result, Log: n.Log}
	step := n.Steps[n.Step]
	switch {
	case !n.Ended.IsZero():
		v.CanClose = true
		switch n.Outcome {
		case progress.Fixed:
			v.Head, v.Class = "Fixed", "good"
		case progress.Part:
			v.Head, v.Class = "Done, but the problem is still there", "warn"
			if n.Undoing() {
				v.Head = "Only part was taken back"
			}
		case progress.Undone:
			v.Head, v.Class = "Taken back", "good"
		case progress.Unchecked:
			v.Head, v.Class = "Done", "good"
		case progress.Refused:
			v.Head, v.Class = "Nothing was changed", "warn"
		default:
			v.Head, v.Class = "This did not work", "bad"
		}
		if n.Key == fix.AllKey && n.Outcome == progress.Part {
			v.Head = "Done, and some problems are still there"
		}
		return v
	case n.Stopped(now):
		v.Head, v.Class, v.CanClose, v.Act = "This stopped without finishing", "bad", true, ""
		v.Result = "whitehat heard nothing from it for " + ago(now.Sub(n.Updated)) + ". The details say how far it got."
		return v
	}
	v.Running, v.Class = true, "note"
	v.Head = "Fixing a problem on " + n.Host
	if n.Key == fix.AllKey {
		v.Head = "Fixing everything whitehat can, on " + n.Host
	}
	words := map[string]string{progress.Approve: "Waiting for you", progress.Fix: "Fixing", progress.Check: "Checking that it worked"}
	if n.Undoing() {
		v.Head = "Taking a fix back on " + n.Host
		words[progress.Fix], words[progress.Check] = "Taking it back", "Looking at how it is now"
	}
	v.Line = fmt.Sprintf("Step %d of %d: %s.", n.Step+1, len(n.Steps), words[step])
	v.Doing = n.Doing
	if n.Parts > 1 && step == progress.Fix {
		v.Doing = fmt.Sprintf("%s (%d of %d)", n.Doing, n.Part+1, n.Parts)
	}
	v.Since = "Started " + ago(now.Sub(n.Started)) + " ago. " + stepTime(n, now) + "This page updates by itself."
	if waitedLong(n, now) {
		v.Act = wording.In("Still waiting for the Windows prompt. If you closed it or clicked No, nothing was changed: press Close.")
		v.CanClose = true
	}
	return v
}

// stepTime says how long the step has run and, when whitehat timed it on an
// earlier run for the same finding, how long it took then: a bar alone does
// not say whether five minutes is usual.
func stepTime(n progress.Note, now time.Time) string {
	if n.Since.IsZero() || n.Steps[n.Step] == progress.Approve {
		return ""
	}
	run := now.Sub(n.Since)
	if n.Usual <= 0 {
		if run < 2*time.Minute {
			return ""
		}
		return "This step has run for " + ago(run) + "; whitehat has not timed it here before. "
	}
	switch {
	case run > n.Usual+n.Usual/2 && run > n.Usual+time.Minute:
		return "This step has run for " + ago(run) + ", longer than the " + ago(n.Usual) + " it took before. It is still working. "
	case run < time.Minute:
		return "This step took about " + ago(n.Usual) + " before. "
	}
	return "This step has run for " + ago(run) + "; it took about " + ago(n.Usual) + " before. "
}

func ago(d time.Duration) string {
	switch m := int(d.Minutes()); {
	case m < 1:
		return "less than a minute"
	case m == 1:
		return "1 minute"
	case m < 120:
		return fmt.Sprintf("%d minutes", m)
	default:
		return fmt.Sprintf("%d hours", m/60)
	}
}
