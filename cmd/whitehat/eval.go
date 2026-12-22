package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/decide"
	"whitehat/internal/llm"
	"whitehat/internal/score"
)

// cmdEval scores local models on the owner's recorded decisions: how often
// does each give the answer the person gave? It reads the decisions, asks the
// local models, and writes a card of counts. It changes nothing else.
func cmdEval(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("eval", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	models := fs.String("models", envOr("WHITEHAT_MODEL", ""), "the local models to score, comma-separated")
	ollama := fs.String("ollama", envOr("OLLAMA_HOST_URL", "http://127.0.0.1:11434"), "where the local models answer")
	max := fs.Int("max", 100, "score on at most this many decisions, the newest")
	part := fs.String("part", "all", "score on all examples, or only on test: the findings \"decisions -export -part train\" left out")
	each := fs.Duration("timeout", 3*time.Minute, "time limit for one answer")
	parse(fs, args)
	names := splitList(*models)
	if *env == "" || len(names) == 0 {
		return fmt.Errorf("eval needs -env and -models name[,name]")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	ds, err := decide.Load(dir)
	if err != nil {
		return err
	}
	if !decide.ValidPart(*part) {
		return fmt.Errorf("-part is all, train or test")
	}
	all := decide.Examples(ds)
	ex := decide.Pick(all, *part)
	if len(all) > 0 && len(ex) == 0 {
		return fmt.Errorf("none of your %d examples falls in the part %q yet; score on -part all", len(all), *part)
	}
	if len(ex) == 0 {
		return fmt.Errorf("none of your %d decisions has a model's lookups with it, so there is nothing to score on. Investigate a finding, then answer it", len(ds))
	}
	if *max > 0 && len(ex) > *max {
		ex = ex[:*max]
	}
	ask := func(ctx context.Context, model string, turns []llm.Turn) (string, error) {
		c, cancel := context.WithTimeout(ctx, *each)
		defer cancel()
		return llm.Converse(c, llm.Options{Host: *ollama, Model: model, JSON: true}, turns)
	}
	card := score.Run(ctx, ex, names, ask, time.Now(), func(model string, done int) {
		fmt.Fprintf(os.Stderr, "\r%s: %d of %d", model, done, len(ex))
		if done == len(ex) {
			fmt.Fprintln(os.Stderr)
		}
	})
	fmt.Print(card.Text())
	for _, m := range names {
		if llm.NoChatFormat(ctx, llm.Options{Host: *ollama, Model: m}) {
			fmt.Printf("Note: %s has no chat format in the local model server (its template is the bare prompt), so it never saw the instructions and its score says little. training/Modelfile.foundation-sec shows how to add one.\n", m)
		}
	}
	path, err := card.Save(dir)
	if err != nil {
		return err
	}
	fmt.Printf("Kept in %s (counts only).\n", path)
	return nil
}
