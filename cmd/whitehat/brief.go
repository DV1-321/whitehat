package main

import (
	"context"
	"flag"
	"fmt"
	"path/filepath"
	"time"

	"whitehat/internal/brief"
	"whitehat/internal/decide"
	"whitehat/internal/investigate"
	"whitehat/internal/llm"
	"whitehat/internal/report"
	"whitehat/internal/wording"
)

// briefNow writes a briefing about the newest assessment (see internal/brief)
// and returns it as text. It reads the environment folder and asks the local
// model; it reaches no host and changes no finding.
func briefNow(ctx context.Context, env string, opt, second llm.Options, max int, limit time.Duration) (string, error) {
	now := func() time.Time { return time.Now().UTC() }
	open, isNew, at, err := report.Open(env, now())
	if err != nil {
		return "", err
	}
	decisions, _ := decide.Load(env)
	due, answered := brief.Due(open, isNew, decisions, brief.Load(env))
	if len(due) == 0 {
		return fmt.Sprintf("Nothing to brief you on: of the %d open findings, none is new to you. The last briefing stays on the overview.", len(open)), nil
	}
	opt.JSON = true
	models := []brief.Model{{Name: opt.Model, Ask: func(ctx context.Context, turns []llm.Turn) (string, error) { return llm.Converse(ctx, opt, turns) }}}
	if second.Model != "" && second.Model != opt.Model {
		opt2 := second
		opt2.JSON = true
		models = append(models, brief.Model{Name: second.Model, Ask: func(ctx context.Context, turns []llm.Turn) (string, error) { return llm.Converse(ctx, opt2, turns) }})
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	b := brief.Run(ctx, env, due, isNew, models, max, now)
	b.Assessment, b.Answered, b.Open = at, answered, len(open)
	if len(b.Items) == 0 {
		return "", fmt.Errorf("no finding could be looked into. %s", b.Stopped)
	}
	file, err := b.Save(env)
	if err != nil {
		return "", err
	}
	text := b.Text() + "\nRecorded in " + filepath.Join(brief.Dir, filepath.Base(file)) + "\n"
	if qs, _, err := report.Questions(env, now(), 0); err == nil && len(qs) > 0 {
		text += fmt.Sprintf("whitehat has %s for you about findings the models could not settle: whitehat decisions -env %s -questions\n", wording.Count(len(qs), "question", "questions"), wording.Arg(env))
	}
	return text, nil
}

// cmdBrief is "whitehat brief": the briefing, started by hand.
func cmdBrief(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("brief", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	model := fs.String("model", envOr("WHITEHAT_MODEL", ""), "the local model")
	second := fs.String("second", "", "a second local model that looks into each finding separately")
	ollama := fs.String("ollama", envOr("OLLAMA_HOST_URL", "http://127.0.0.1:11434"), whereHelp)
	max := fs.Int("max", brief.Max, fmt.Sprintf("how many findings to look into this time (at most %d); the rest wait for the next briefing", brief.MaxLimit))
	limit := fs.Duration("timeout", 10*time.Minute, "time limit for the whole briefing")
	show := fs.Bool("show", false, "print the newest briefing again and exit; asks no model")
	parse(fs, args)
	if *env == "" {
		return fmt.Errorf("brief needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	if *show {
		b := brief.Newest(dir)
		if b == nil {
			return fmt.Errorf("there is no briefing in %s yet", filepath.Join(dir, brief.Dir))
		}
		fmt.Print(b.Text())
		return nil
	}
	if *model == "" {
		return fmt.Errorf("brief needs -model (or WHITEHAT_MODEL): the local model that does the looking. One investigation may make %d lookups", investigate.MaxLookups)
	}
	text, err := briefNow(ctx, dir, modelIn(dir, *ollama, *model), modelIn(dir, *ollama, *second), *max, *limit)
	if err != nil {
		return err
	}
	fmt.Print(text)
	if p, err := report.WriteDashboard(dir, time.Now().UTC()); err == nil {
		fmt.Println(p)
	}
	return nil
}
