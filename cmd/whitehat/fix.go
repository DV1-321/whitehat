package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/fix"
	"whitehat/internal/llm"
	"whitehat/internal/remediate"
	"whitehat/internal/report"
)

// cmdFix applies what one finding offers: its built-in fixes, or a command a
// local model drafted and a person approved. See internal/fix for the rules.
func cmdFix(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("fix", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder): its charter decides what is allowed, and the log is kept there")
	key := fs.String("key", "", "the finding to fix, by its key (see -list)")
	list := fs.Bool("list", false, "list the open findings and what whitehat could do about each")
	undo := fs.Bool("undo", false, "with -key: reverse the built-in fixes whitehat made for that finding; with -proposal: reverse a built-in fix a model chose")
	propose := fs.Bool("propose", false, "with -key: ask the local model to draft a command for a finding with no built-in fix; nothing runs")
	proposal := fs.String("proposal", "", "run what a model suggested (a drafted command, or a built-in fix it chose), by its ID")
	sha := fs.String("sha", "", "with -proposal: the SHA-256 printed with what you read")
	model := fs.String("model", envOr("WHITEHAT_MODEL", ""), "with -propose: the local model")
	ollama := fs.String("ollama", envOr("OLLAMA_HOST_URL", "http://127.0.0.1:11434"), "with -propose: where the local model answers")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	pause := fs.Bool("pause", false, "wait for Enter before exiting (used when started from the button page)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data, for the assessment that follows a fix on this computer")
	noCheck := fs.Bool("no-recheck", false, "after a fix, do not read the host again and assess; the finding then stays as it was until the next collection")
	fs.Parse(args)
	if *pause {
		defer func() {
			if err != nil {
				fmt.Fprintln(os.Stderr, "whitehat:", err)
				err = nil
			}
			fmt.Print("\nPress Enter to close this window.")
			bufio.NewReader(os.Stdin).ReadString('\n')
		}()
	}
	if *env == "" {
		return fmt.Errorf("fix needs -env: the charter there decides what whitehat may change")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	local := fix.LocalHost(dir, c, now)
	opt := fix.Options{LogDir: dir, Now: now}
	confirm := func(what string) error {
		if *yes {
			return nil
		}
		fmt.Print(what + "\nType APPLY to go ahead: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "APPLY" {
			return fmt.Errorf("not confirmed; nothing was changed")
		}
		return nil
	}
	elevated := func(p *fix.Plan) error {
		if p.Local && !collect.Elevated() {
			return fmt.Errorf("changing this computer needs administrator rights; run this from an elevated prompt")
		}
		if p.Local {
			fmt.Fprint(os.Stderr, remediate.FolderWarning(ctx, remediate.Local, dir))
		}
		return nil
	}
	// after is the last step of a fix: on this computer whitehat reads it
	// again and assesses, so the finding shows at once how it stands now.
	// A fix made on another host over SSH is followed by reading that host
	// again over the same access.
	after := func(p *fix.Plan) {
		switch {
		case *noCheck:
			fmt.Println("\nCollect from " + p.Host.Name + " and assess again to see the finding clear.")
		case p.Local:
			recheckAfter(ctx, dir, *data)
		default:
			recheckOtherAfter(ctx, dir, *data, p.Host.Name)
		}
	}

	switch {
	case *list:
		findings, err := fix.Latest(dir)
		if err != nil {
			return err
		}
		expected := report.Expected(dir, findings)
		fixed := report.Fixed(dir, findings)
		for _, f := range findings {
			p, err := fix.For(dir, f.Key, local)
			if err != nil {
				continue
			}
			fmt.Printf("%s\n  %s (%s, %s)\n", f.Key, f.Title, f.Host, f.Severity)
			if d, ok := expected[f.Key]; ok {
				fmt.Printf("  you said you expect this (%s): not counted as open\n", d.At.UTC().Format("2006-01-02"))
			}
			if at, ok := fixed[f.Key]; ok {
				fmt.Printf("  fixed by whitehat %s: not counted as open; the next collection from %s confirms it\n", at.UTC().Format("2006-01-02 15:04 UTC"), f.Host)
				continue
			}
			if f.FixesPartial {
				fmt.Println("  the built-in fix covers part of this finding; the rest is by hand")
			}
			switch {
			case p.NoFix:
				fmt.Println("  no built-in fix; by hand, or: whitehat fix -env " + *env + " -propose -key " + f.Key)
			case p.Blocked != "":
				fmt.Println("  not possible now: " + strings.SplitN(p.Blocked, "\n", 2)[0])
			default:
				for _, s := range p.Steps {
					fmt.Println("  can do: " + s.Title)
				}
			}
		}
		return nil

	case *proposal != "" && *undo:
		pr, err := fix.LoadChoice(dir, *proposal)
		if err != nil {
			return err
		}
		if pr.Host == local && !collect.Elevated() {
			return fmt.Errorf("changing this computer needs administrator rights; run this from an elevated prompt")
		}
		if err := pr.UndoChoice(ctx, dir, local, opt); err != nil {
			return fmt.Errorf("not undone: %v", err)
		}
		fmt.Println("[undone] " + pr.Kind + " " + pr.Target + " on " + pr.Host)
		return nil

	case *proposal != "":
		pr, err := fix.LoadProposal(dir, *proposal, *sha)
		if err != nil {
			return err
		}
		p, err := fix.For(dir, pr.Key, local)
		if err != nil {
			return err
		}
		if err := elevated(p); err != nil {
			return err
		}
		if err := confirm(pr.Describe(p)); err != nil {
			return err
		}
		out, err := pr.Run(ctx, dir, local, opt)
		fmt.Print(out)
		if pr.Kind != "" {
			if err != nil {
				return err
			}
			fmt.Printf("\nTo undo it: whitehat fix -env %s -undo -proposal %s\n", *env, pr.ID)
			after(p)
			return nil
		}
		if err != nil {
			return fmt.Errorf("the command failed: %v", err)
		}
		fmt.Println("The command ran without an error. That alone does not show the finding is fixed: a new collection and assessment does.")
		after(p)
		return nil

	case *key == "":
		return fmt.Errorf("say which finding with -key, or use -list")

	case *propose:
		if *model == "" {
			return fmt.Errorf("-propose needs -model (or WHITEHAT_MODEL)")
		}
		lopt := llm.Options{Host: *ollama, Model: *model}
		ask := func(ctx context.Context, f assess.Finding) (llm.Draft, error) { return llm.Propose(ctx, lopt, f) }
		pr, p, err := fix.Draft(ctx, dir, *key, local, *model, ask, now)
		if err != nil {
			return err
		}
		fmt.Print(pr.Describe(p))
		fmt.Printf("\nTo run exactly this command: whitehat fix -env %s -proposal %s -sha %s\n", *env, pr.ID, pr.SHA256)
		return nil
	}

	p, err := fix.For(dir, *key, local)
	if err != nil {
		return err
	}
	if p.Blocked != "" {
		return fmt.Errorf("%s", p.Blocked)
	}
	if err := elevated(p); err != nil {
		return err
	}
	if *undo {
		for _, l := range p.Undo(ctx, opt) {
			fmt.Println(l)
		}
		return nil
	}
	if err := confirm(p.Describe()); err != nil {
		return err
	}
	results, err := p.Apply(ctx, opt)
	if err != nil {
		return err
	}
	fmt.Print(fix.Lines(results))
	after(p)
	return nil
}
