package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/fix"
	"whitehat/internal/progress"
	"whitehat/internal/recheck"
	"whitehat/internal/remediate"
	"whitehat/internal/wording"
)

// Taking a fix back ("whitehat fix -undo", and Undo on the page), and keeping
// to it on another computer. See internal/fix, undo.go, and
// internal/remediate, undone.go and taken.go.

// takenThere remembers, for one run, what each other host's own whitehat
// says was taken back on it. A host is asked the first time it matters.
type takenThere struct {
	dir string // the environment folder of this run
	by  map[string][]remediate.Taken
}

func askThere(dir string) takenThere {
	return takenThere{dir: dir, by: map[string][]remediate.Taken{}}
}

func (t takenThere) of(ctx context.Context, host string, run remediate.Runner) []remediate.Taken {
	list, asked := t.by[host]
	if !asked {
		// No answer, or none it understands: then nothing is known to be taken
		// back there, and the protection counts for more.
		answer, err := run(ctx, remediate.RemoteTaken, "")
		said := remediate.ReadTaken(answer)
		list = remediate.StillTaken(t.dir, host, said)
		t.by[host] = list
		if err == nil && (len(said) > 0 || len(agent.LoadReach(t.dir)[host].Taken) > 0) {
			// For the page, which then says why the finding is left alone.
			if err := agent.NoteReach(t.dir, host, func(r *agent.Reached) { r.Taken = said }); err != nil {
				fmt.Fprintln(os.Stderr, "whitehat: could not note what was taken back on "+host+":", err)
			}
		}
	}
	return list
}

// without is p with only the steps nobody took back on its own host, and
// when the last of the others was taken back. A plan of this computer comes
// back as it is: its own log says what was taken back here (fix.All).
func (t takenThere) without(ctx context.Context, p *fix.Plan, run remediate.Runner) (*fix.Plan, time.Time) {
	var last time.Time
	if p.Local || len(p.Steps) == 0 {
		return p, last
	}
	if run == nil {
		run = awayRun(p.Dest)
	}
	q := *p
	q.Steps = nil
	list := t.of(ctx, p.Host.Name, run)
	for _, s := range p.Steps {
		if at, ok := remediate.WasTaken(list, s.Kind, s.Target); ok {
			if at.After(last) {
				last = at
			}
			continue
		}
		q.Steps = append(q.Steps, s)
	}
	return &q, last
}

// tookBackThere says that a fix was taken back on the computer it was made on.
func tookBackThere(at time.Time) string {
	return "whitehat's fix of it was taken back on that computer on " + at.Local().Format("2006-01-02")
}

// undoneWords says how taking a fix back ended, in the page's one line.
func undoneWords(p *fix.Plan) string {
	s := "It is as it was before whitehat changed it, and whitehat leaves it that way until you ask for the fix again."
	if !p.Local {
		s += " If the whitehat installed on " + p.Host.Name + " makes that fix by itself, take it back on its own page too."
	}
	return s
}

// undoRun takes back what p says and reads the computer again, so that the
// page shows at once how it is now.
func undoRun(ctx context.Context, dir, data string, p *fix.Plan, opt fix.Options, tr *progress.Tracker, noCheck bool) error {
	tr.At(progress.Fix, "Taking it back on "+p.Host.Name+".")
	lines := p.Undo(ctx, opt)
	for _, l := range lines {
		fmt.Println(l)
	}
	tr.Log(strings.Join(lines, "\n"))
	done, why := fix.UndoLines(lines)
	if done == 0 {
		tr.End(progress.Failed, "This could not be taken back. "+plainError(fmt.Errorf("%s", strings.Join(why, "; "))))
		if tr != nil {
			return nil // the page has it in words
		}
		return undoEnd(lines)
	}
	var err error
	switch {
	case noCheck:
		fmt.Println("\nCollect from " + p.Host.Name + " and assess again to see how it is now.")
	case p.AsYou && p.RunsAnywhere():
		// Reading the computer needs rights this run does not have; whitehat's
		// own code kept what it found after the change.
		err = cmdAssess(ctx, []string{"-env", dir, "-data", data})
	case p.Local:
		err = recheckHere(ctx, dir, data, recheck.AfterUndo, tr)
	default:
		err = recheckOtherAfter(ctx, dir, data, recheck.AfterUndo, p.Host.Name, tr)
	}
	words := undoneWords(p)
	if err != nil {
		words += " whitehat could not read " + p.Host.Name + " again, so the page shows it as it was: " + plainError(err)
	}
	fmt.Println("\n" + words)
	outcome := progress.Undone
	if len(why) > 0 {
		outcome, words = progress.Part, "Only part of it could be taken back. "+plainError(fmt.Errorf("%s", strings.Join(why, "; ")))
	}
	tr.End(outcome, words)
	return nil
}

// undoList prints what there is to take back, newest first.
func undoList(dir, local string) {
	list := fix.ToTakeBack(dir, local)
	if len(list) == 0 {
		fmt.Println("whitehat has made no change that still stands and that it can take back.")
		return
	}
	for _, t := range list {
		by := "you asked for it"
		if t.Alone {
			by = "whitehat did it by itself"
		}
		fmt.Printf("%s\n  %s (%s, %s, %s)\n", t.ID(), t.Title, t.Host, t.At.Local().Format("2006-01-02 15:04"), by)
		if t.Why != "" {
			fmt.Println("  not from here: " + t.Why)
			continue
		}
		fmt.Println("  to take it back: whitehat fix -env " + wording.Arg(filepath.Clean(dir)) + " -undo -id " + t.ID())
	}
}
