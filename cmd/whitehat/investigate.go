package main

import (
	"context"
	"flag"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/fix"
	"whitehat/internal/investigate"
	"whitehat/internal/llm"
	"whitehat/internal/wording"
)

// investigateOne lets the local model look into one finding (see
// internal/investigate) and, when the model names a built-in fix, has
// internal/fix check that choice. It returns the text for the person and,
// when a choice passed, the proposal a person may approve. Nothing on any
// host is read or changed here.
//
// With a second model the same finding is looked into twice, separately, and
// the text begins with whether the two agree. A fix is then offered only when
// both models named the same one.
func investigateOne(ctx context.Context, env, key, local string, opt, second llm.Options) (string, *fix.Proposal, *fix.Plan, error) {
	now := time.Now().UTC()
	c, err := investigate.Load(env, key, now)
	if err != nil {
		return "", nil, nil, err
	}
	p, err := fix.For(env, key, local)
	if err != nil {
		return "", nil, nil, err
	}
	// The model is shown the catalogue of fixes only where a choice could be
	// offered at all: no built-in fix on the finding, and the charter's leave.
	canChoose := p.NoFix && p.Charter.Rules.ModelFixes == "approve"
	opt.JSON = true
	ask := func(ctx context.Context, turns []llm.Turn) (string, error) { return llm.Converse(ctx, opt, turns) }
	rep := investigate.Run(ctx, c, opt.Model, canChoose, ask, now)
	reps := []*investigate.Report{rep}
	if second.Model != "" && second.Model != opt.Model {
		opt2 := second
		opt2.JSON = true
		ask2 := func(ctx context.Context, turns []llm.Turn) (string, error) { return llm.Converse(ctx, opt2, turns) }
		rep2 := investigate.Run(ctx, c, second.Model, canChoose, ask2, now)
		rep.Pair, rep2.Pair = rep2.ID, rep.ID
		reps = append(reps, rep2)
	}
	var b strings.Builder
	if len(reps) == 2 {
		b.WriteString(investigate.Compare(reps[0], reps[1]) + "\n")
	}
	for i, r := range reps {
		if len(reps) == 2 {
			fmt.Fprintf(&b, "%s\n%s opinion: %s\n%s\n", strings.Repeat("=", 60), []string{"First", "Second"}[i], r.Model, strings.Repeat("=", 60))
		}
		b.WriteString(r.Text())
		if file, err := r.Save(env); err != nil {
			fmt.Fprintf(&b, "\nThe record of this investigation could not be written: %v\n", err)
		} else {
			fmt.Fprintf(&b, "\nRecorded in %s\n\n", filepath.Join(investigate.Dir, filepath.Base(file)))
		}
	}
	b.WriteString("To have whitehat remember your own answer, press \"I expect this\" or \"I do not expect this\" on the finding, or: whitehat decisions -env " + wording.Arg(env) + " -key " + key + " -verdict expected\n")
	if len(reps) == 2 && !investigate.SameFix(reps[0], reps[1]) {
		if reps[0].Fix != nil || reps[1].Fix != nil {
			b.WriteString("\nNo fix is offered: the two models did not name the same built-in fix.\n")
		}
		rep.Fix = nil
	}
	switch {
	case len(p.Steps) > 0 && p.Blocked == "":
		b.WriteString("\nwhitehat has a built-in fix for this finding: \"Fix this\" on the page, or whitehat fix -env " + wording.Arg(env) + " -key " + key + "\n")
	case rep.Fix != nil:
		pr, _, err := fix.Choose(env, key, local, opt.Model, rep.Fix.Kind, rep.Fix.Target, rep.Why, now)
		if err != nil {
			fmt.Fprintf(&b, "\nNo fix is offered: %v\n", err)
			break
		}
		b.WriteString("\n" + strings.Repeat("-", 60) + "\n" + pr.Describe(p))
		return b.String(), pr, p, nil
	case p.NoFix && !canChoose:
		b.WriteString("\nThe model was not asked to suggest a fix, because the charter does not allow that (model_fixes).\n")
	}
	return b.String(), nil, p, nil
}

// cmdInvestigate is "whitehat investigate": the same as the page's
// Investigate button.
func cmdInvestigate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("investigate", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	key := fs.String("key", "", "the finding to look into, by its key (see: whitehat fix -list)")
	model := fs.String("model", envOr("WHITEHAT_MODEL", ""), "the local model")
	second := fs.String("second", "", "a second local model that looks into the same finding separately, for a second opinion")
	ollama := fs.String("ollama", envOr("OLLAMA_HOST_URL", "http://127.0.0.1:11434"), whereHelp)
	list := fs.Bool("list", false, "list the lookups an investigation may make, and exit")
	parse(fs, args)
	if *list {
		for _, l := range investigate.Lookups {
			arg := ""
			if l.Arg != "" {
				arg = " <" + l.Arg + ">"
			}
			fmt.Printf("%s%s\n    %s\n", l.ID, arg, l.Text)
		}
		fmt.Printf("\nEvery lookup reads the inventories already in the environment folder, or the charter. None reaches a host.\nOne investigation may make %d of them.\n", investigate.MaxLookups)
		return nil
	}
	switch {
	case *env == "":
		return fmt.Errorf("investigate needs -env <folder>: no environment was found. To make yours: whitehat init")
	case *key == "":
		return fmt.Errorf("say which finding with -key (whitehat fix -env %s -list shows the keys)", wording.Arg(*env))
	case *model == "":
		return fmt.Errorf("investigate needs -model (or WHITEHAT_MODEL): the local model that does the looking")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	cs, err := investigate.Load(dir, *key, time.Now().UTC())
	if err != nil {
		return err
	}
	text, pr, _, err := investigateOne(ctx, dir, *key, fix.LocalHost(dir, cs.Charter, time.Now().UTC()), modelFor(dir, cs.Charter, *ollama, *model), modelFor(dir, cs.Charter, *ollama, *second))
	if err != nil {
		return err
	}
	fmt.Print(text)
	if pr != nil {
		fmt.Printf("\nTo apply exactly this fix: whitehat fix -env %s -proposal %s -sha %s\n", wording.Arg(*env), pr.ID, pr.SHA256)
	}
	return nil
}
