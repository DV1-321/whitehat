package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"whitehat/internal/collect"
	"whitehat/internal/fix"
	"whitehat/internal/progress"
	"whitehat/internal/remediate"
	"whitehat/internal/report"
)

// allOptions are the switches of "whitehat fix -all".
type allOptions struct {
	Part    string // "", admin or here
	Yes     bool
	NoCheck bool
	Prog    bool // keep the page's progress note
	More    bool // another part follows: leave the note open
}

// fixAll is "whitehat fix -all": every open finding whose built-in fix may
// start without a further question (fix.All), one after the other, each host
// read again once its fixes are done, and a count at the end of what went
// away and what is still there.
//
// It does nothing "whitehat fix -key" would not do for each finding: the same
// plans under the same charter rules. A fix that asks first, the decoy list
// and a finding without a built-in fix are left, and said.
//
// What changes this computer needs administrator rights and what runs as the
// person must not have them, so one window does one of the two. The page
// starts both in turn (-part admin with -more, then -part here); from a
// terminal, -all does what the window it runs in can and says what is left
// for the other kind.
func fixAll(ctx context.Context, dir, data string, o allOptions) (admin int, err error) {
	now := time.Now().UTC()
	b, err := report.FixAll(dir, now)
	if err != nil {
		return 0, err
	}
	elev := collect.Elevated()
	var plans []*fix.Plan
	var later []string
	switch o.Part {
	case "admin":
		if !elev {
			return 0, fmt.Errorf("changing this computer needs administrator rights; run this from a window opened as administrator")
		}
		plans = b.Admin()
	case "here", "":
		for _, p := range b.Do {
			switch {
			case p.Local && !p.AsYou && o.Part == "here":
				// The page ran these before, in the elevated part.
			case p.AsYou && elev:
				later = append(later, p.Host.Name+": "+p.Finding.Title+" (runs only as you: start whitehat fix -all once more from an ordinary window, not one opened as administrator)")
			case p.Local && !p.AsYou && !elev:
				admin++
				later = append(later, p.Host.Name+": "+p.Finding.Title+" (needs administrator rights)")
			default:
				plans = append(plans, p)
			}
		}
	default:
		return 0, fmt.Errorf("-part %q: it is admin or here", o.Part)
	}
	var tr *progress.Tracker
	if o.Prog {
		tr = progress.Open(dir, "Everything whitehat can fix", strings.Join(fix.Hosts(b.Do), ", "), fix.AllKey, []string{progress.Fix, progress.Check})
	}
	if len(plans) > 0 && !o.Yes {
		fmt.Println("whitehat would fix these, one after the other:")
		for _, p := range plans {
			fmt.Printf("  %s: %s\n", p.Where(), p.Finding.Title)
			for _, s := range p.Steps {
				fmt.Println("      " + s.Title)
			}
		}
		fmt.Print("Each is what \"whitehat fix -key\" does for that finding; every change is written to " + remediate.LogWords + ".\nType APPLY to go ahead: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "APPLY" {
			return 0, fmt.Errorf("not confirmed; nothing was changed")
		}
	}

	opt := fix.Options{LogDir: dir, Now: now, Run: allRun}
	ran := map[string]bool{}
	there := askThere(dir)
	gone, still, done := 0, 0, 0
	var stayed []string
	for _, h := range fix.Hosts(plans) {
		var mine []*fix.Plan
		for _, p := range plans {
			if p.Host.Name == h {
				mine = append(mine, p)
			}
		}
		tr.At(progress.Fix, "Fixing on "+h+".")
		worked := map[string]bool{}
		asYouOnly, warned := true, false
		for _, p := range mine {
			tr.Item(done, len(plans), p.Finding.Title+" ("+h+")")
			done++
			fmt.Printf("\n%s (%s)\n", p.Finding.Title, h)
			if !p.AsYou {
				asYouOnly = false
				if p.Local && !warned {
					fmt.Fprint(os.Stderr, remediate.FolderWarning(ctx, remediate.Local, dir))
					warned = true
				}
			}
			q, took := there.without(ctx, p, allRun)
			if len(q.Steps) == 0 && !took.IsZero() {
				// Fix this on the finding makes it again; one press for
				// everything does not.
				why := tookBackThere(took) + ": press Fix this on the finding to have it made again"
				fmt.Println("[left] " + why)
				tr.Log(p.Finding.Title + " (" + h + "): " + why)
				continue
			}
			if q = q.Fresh(ran); len(q.Steps) == 0 {
				// Its fix is one a finding above named too, and ran there.
				fmt.Println("[done above] the same fix ran for another finding")
				tr.Log(p.Finding.Title + " (" + h + "): the same fix ran for another finding above.")
				worked[p.Finding.Key] = true
				continue
			}
			results, err := q.Apply(ctx, opt)
			if err != nil {
				fmt.Println(plainError(err))
				tr.Log(p.Finding.Title + " (" + h + "): " + plainError(err))
				continue
			}
			out := fix.Lines(results)
			fmt.Print(out)
			tr.Log(p.Finding.Title + " (" + h + "):\n" + out)
			worked[p.Finding.Key] = allFine(results)
		}
		// The host is read again once, after all of its fixes. A fix that ran
		// as the person checked its own work: reading this computer again
		// needs the rights it must not have.
		checked := false
		if !o.NoCheck && !asYouOnly {
			other := h
			if mine[0].Local {
				other = ""
			}
			if err := recheckNow(ctx, dir, data, "after a fix", other, tr); err != nil {
				fmt.Fprintln(os.Stderr, "\nwhitehat could not read "+h+" again by itself:", err)
				tr.Log("whitehat could not read " + h + " again to see what worked: " + plainError(err))
			} else {
				checked = true
			}
		}
		open := hostFindings(dir, h)
		for _, p := range mine {
			ok := worked[p.Finding.Key]
			f, there := open[p.Finding.Key]
			if checked && !p.AsYou {
				ok = !there
			}
			if ok {
				gone++
				continue
			}
			still++
			line := h + ": " + p.Finding.Title
			if there {
				if why := report.Stays(dir, f, time.Now().UTC()); why != "" {
					line += " (" + why + ")"
				}
			}
			stayed = append(stayed, line)
		}
	}

	if len(stayed) > 0 {
		text := "Still there:\n  " + strings.Join(stayed, "\n  ")
		fmt.Println("\n" + text)
		tr.Log(text)
	}
	if len(later) > 0 {
		fmt.Println("\nNot done from this window:\n  " + strings.Join(later, "\n  "))
	}
	if len(b.Left) > 0 && o.Part != "here" {
		var lines []string
		for _, l := range b.Left {
			lines = append(lines, l.Finding.Host+": "+l.Finding.Title+" ("+l.Why+")")
		}
		text := "Left for you:\n  " + strings.Join(lines, "\n  ")
		fmt.Println("\n" + text)
		tr.Log(text)
	}
	g, s := tr.Tally(gone, still)
	outcome, summary := allSummary(g, s)
	fmt.Println("\n" + summary)
	switch {
	case tr == nil:
	case o.More:
		// The page starts the other part next; the note stays open for it.
		tr.At(progress.Fix, "Next: the fixes that run as you or on other computers.")
	default:
		tr.End(outcome, summary)
	}
	// A run that made nothing go away and left something ends as one that
	// did not work. The page reads the note instead, as for one fix.
	return admin, allEnd(g, s, o)
}

// allEnd is how a run of every fix ends, from how many problems went away
// and how many are still there.
func allEnd(gone, still int, o allOptions) error {
	if gone == 0 && still > 0 && !o.Prog && !o.More {
		return errFound
	}
	return nil
}

// allRun is nil: each plan runs on this computer or over SSH, as it says. A
// test puts its own runner here.
var allRun remediate.Runner

// allFine reports whether every step of a fix found the computer fine or made
// it so.
func allFine(results []remediate.Result) bool {
	for _, r := range results {
		if r.State != "fixed" && r.State != "ok" {
			return false
		}
	}
	return len(results) > 0
}

// allSummary says how a run of several fixes ended, in one line.
func allSummary(gone, still int) (outcome, text string) {
	problems := func(n int) string {
		if n == 1 {
			return "1 problem"
		}
		return fmt.Sprintf("%d problems", n)
	}
	switch {
	case gone == 0 && still == 0:
		return progress.Refused, "Nothing was changed: there was nothing whitehat could fix by itself."
	case still == 0:
		if gone == 1 {
			return progress.Fixed, "whitehat fixed the 1 problem it could, and checked."
		}
		return progress.Fixed, "whitehat fixed all " + problems(gone) + " it could, and checked."
	case gone == 0:
		if still == 1 {
			return progress.Part, "whitehat ran the fix, and the problem is still there. The details say why."
		}
		return progress.Part, "whitehat ran the fixes, and all " + problems(still) + " are still there. The details say why for each."
	}
	are := "are"
	if still == 1 {
		are = "is"
	}
	return progress.Part, fmt.Sprintf("whitehat fixed %d of %s. %d %s still there; the details say which and why.", gone, problems(gone+still), still, are)
}
