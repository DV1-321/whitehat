package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/decide"
	"whitehat/internal/investigate"
	"whitehat/internal/report"
	"whitehat/internal/wording"
)

// questionsText is what whitehat asks the owner now, for a terminal.
func questionsText(env string) (string, error) {
	qs, _, err := report.Questions(env, time.Now().UTC(), 0)
	if err != nil {
		return "", err
	}
	if len(qs) == 0 {
		return "whitehat has no questions for you. It asks when a briefing leaves a finding unsettled.\n", nil
	}
	var s strings.Builder
	fmt.Fprintf(&s, "whitehat has %s for you. The models could not settle this, and only you know the answer.\n", wording.Count(len(qs), "question", "questions"))
	for i, q := range qs {
		fmt.Fprintf(&s, "\n%d. [%s] %s: %s\n   %s\n   %s\n   yes: whitehat decisions -env %s -key %s -verdict expected\n   no:  whitehat decisions -env %s -key %s -verdict unexpected\n",
			i+1, q.Severity, q.Host, q.Title, q.Ask, q.Why, wording.Arg(env), q.Key, wording.Arg(env), q.Key)
	}
	s.WriteString("\nAdd -note \"why\" to either. An answer is remembered as your decision. A yes also takes the finding out of the open ones and out of the score, for as long as it stays about the same things.\n")
	return s.String(), nil
}

// cmdDecisions is "whitehat decisions": the owner's own answers about
// findings (see internal/decide). With -key and -verdict it records one;
// with -export it writes training examples; with -forget it removes one;
// otherwise it lists them.
func cmdDecisions(args []string) error {
	fs := flag.NewFlagSet("decisions", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	key := fs.String("key", "", "the finding you are answering about, by its key (see: whitehat fix -list)")
	verdict := fs.String("verdict", "", "your answer: expected or unexpected")
	always := fs.Bool("always", false, "with -key: always expect this finding on that host, also when it lists something more (offered after you answered expected several times in a row; never for a critical finding or a warning sign)")
	note := fs.String("note", "", "why, in your own words (optional, one line)")
	export := fs.String("export", "", "write the decisions that have a model's lookups as training examples (JSON lines) to this file")
	part := fs.String("part", "all", "with -export: all, train (about four findings in five) or test (the rest, kept for \"whitehat eval -part test\")")
	forget := fs.String("forget", "", "remove the decision with this ID")
	confirm := fs.Bool("confirm", false, "show the answers \"I expect this\" that wait for your confirmation and, when you type YES, keep them where only administrators can change them (needs administrator rights)")
	pause := fs.Bool("pause", false, "with -confirm: wait for Enter before exiting (used when started from the button page)")
	questions := fs.Bool("questions", false, "show what whitehat asks you about findings a briefing left unsettled")
	parse(fs, args)
	if *env == "" {
		return fmt.Errorf("decisions needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	switch {
	case *confirm:
		return confirmAnswers(dir, *pause, fs)
	case *questions:
		text, err := questionsText(dir)
		fmt.Print(text)
		return err
	case *forget != "":
		ok, err := decide.Forget(dir, *forget)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("there is no decision %s", *forget)
		}
		fmt.Println("Forgotten.")
		return nil
	case *always:
		if *key == "" || (*verdict != "" && *verdict != "expected") {
			return fmt.Errorf("-always needs -key <finding>, and goes only with the answer expected")
		}
		if ok, why := report.Always(dir, *key, time.Now().UTC()); !ok {
			return fmt.Errorf("whitehat did not keep that: %s", why)
		}
		d, err := investigate.DecideAlways(dir, *key, *note, time.Now().UTC())
		if err != nil {
			return err
		}
		fmt.Printf("Remembered: you always expect %q on %s. %s\n", d.Title, d.Host, report.Effect(dir, d.Key, time.Now().UTC()))
		fmt.Printf("To take it back: whitehat decisions -env %s -forget %s\n", wording.Arg(*env), d.ID)
		return nil
	case *key != "" || *verdict != "":
		if *key == "" || *verdict == "" {
			return fmt.Errorf("recording a decision needs both -key and -verdict expected|unexpected")
		}
		asked := ""
		if qs, _, err := report.Questions(dir, time.Now().UTC(), 0); err == nil {
			for _, q := range qs {
				if q.Key == *key {
					asked = q.Ask
				}
			}
		}
		d, err := investigate.Decide(dir, *key, *verdict, *note, asked, time.Now().UTC())
		if err != nil {
			return err
		}
		fmt.Printf("Remembered: you marked %q on %s as %s. %s\n", d.Title, d.Host, d.Verdict, report.Effect(dir, d.Key, time.Now().UTC()))
		if len(d.Opinions) == 0 {
			fmt.Println("No investigation of this finding is on record, so this decision cannot serve as a training example. Investigate first if you want that.")
		}
		fmt.Printf("To take it back: whitehat decisions -env %s -forget %s\n", wording.Arg(*env), d.ID)
		return nil
	}
	ds, err := decide.Load(dir)
	if err != nil {
		return err
	}
	if !decide.ValidPart(*part) {
		return fmt.Errorf("-part is all, train or test")
	}
	if *export != "" {
		f, err := os.OpenFile(*export, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		n, err := decide.Export(ds, *part, f)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		fmt.Printf("Wrote %d examples (part: %s) from %d decisions to %s.\n", n, *part, len(ds), *export)
		fmt.Println("Each example holds rows of a host's inventory: keep the file as private as the environment folder.")
		fmt.Println("A fine-tune needs a few hundred examples to be worth running; see docs/TRAINING.md.")
		return nil
	}
	if len(ds) == 0 {
		fmt.Println("No decisions yet. Record one with -key <finding> -verdict expected|unexpected, or with the buttons on a finding.")
		return nil
	}
	usable := 0
	waits := map[string]bool{}
	for _, w := range decide.Waiting(dir) {
		waits[w.ID] = true
	}
	for _, d := range ds {
		with := ""
		for _, o := range d.Opinions {
			if len(o.Steps) > 0 {
				with = "  (has lookups)"
			}
		}
		if with != "" {
			usable++
		}
		fmt.Printf("%s  %s  %-10s  %s  %s%s\n", d.ID, d.At.Local().Format("2006-01-02"), d.Verdict, d.Host, d.Title, with)
		if d.Note != "" {
			fmt.Printf("    %q\n", d.Note)
		}
		if waits[d.ID] {
			fmt.Println("    waits for your confirmation: until then it sets no finding aside")
		}
	}
	if len(waits) > 0 {
		fmt.Printf("\n%s for your confirmation. To confirm: whitehat decisions -confirm (or \"Confirm my answers\" on whitehat's page).\n", wording.Count(len(waits), "answer waits", "answers wait"))
	}
	fmt.Printf("\n%d decisions, %d with a model's lookups (those can become training examples: -export <file>).\n", len(ds), usable)
	// The tuning kit refuses below this many examples (training/tune.py).
	if kit := 200; usable < kit {
		fmt.Printf("Tuning the local model on your answers needs about %d such examples; %d to go. Until then it reads your earlier answers as a lookup and is not changed by them.\n", kit, kit-usable)
	} else {
		fmt.Println("That is enough to tune the local model on your answers: see docs/TRAINING.md.")
	}
	return nil
}
