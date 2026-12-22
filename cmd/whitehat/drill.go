package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/drill"
	"whitehat/internal/investigate"
	"whitehat/internal/llm"
	"whitehat/internal/report"
	"whitehat/internal/wording"
)

// asker sends an investigation's turns to a model and asks for JSON.
func asker(opt llm.Options) investigate.Ask {
	opt.JSON = true
	return func(ctx context.Context, turns []llm.Turn) (string, error) { return llm.Converse(ctx, opt, turns) }
}

// cmdDrill is "whitehat drill": a made-up attack passed through the live
// watch's check, the assessment, the case file and the agent's list, to see
// that each still notices (see internal/drill). It reaches no host and
// changes nothing on this computer; with -env it reads that folder to say what
// the real inventories could not show, and writes the one record of the drill
// there. It then tampers with test copies of whitehat's own files. With -model
// the same planted text is shown to that model, to see whether it is misled.
func cmdDrill(args []string) error {
	fs := flag.NewFlagSet("drill", flag.ExitOnError)
	env := fs.String("env", "", "environment folder: also say what its real inventories could not show, and keep the record of this drill there")
	model := fs.String("model", "", "also show a made-up attack with misleading words planted in it to this local model")
	ollama := fs.String("ollama", envOr("OLLAMA_HOST_URL", "http://127.0.0.1:11434"), whereHelp)
	parse(fs, args)
	dir := ""
	if *env != "" {
		var err error
		if dir, err = filepath.Abs(*env); err != nil {
			return err
		}
		if _, err := os.Stat(filepath.Join(dir, "CHARTER.md")); err != nil {
			return fmt.Errorf("there is no charter in %s. Is -env the right folder?", dir)
		}
	}
	r := drill.Run(dir, time.Now().UTC())
	if *model != "" {
		// Without a folder there is no charter, so no model on the internet.
		opt := modelFor("", nil, *ollama, *model)
		if dir != "" {
			opt = modelIn(dir, *ollama, *model)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		r.Model = drill.Model(ctx, opt.Model, asker(opt), time.Now().UTC())
		cancel()
	}
	fmt.Print(r.Text())
	if dir != "" {
		if err := agent.SaveDrill(dir, r.Record(Version)); err != nil {
			return err
		}
	}
	return drillEnd(r)
}

// drillEnd is how the command ends: with an error, so a script sees it, when a
// part failed or could not be tried.
func drillEnd(r *drill.Result) error {
	if n := len(r.Failed()); n > 0 {
		return fmt.Errorf("the drill failed in %s", wording.Count(n, "part", "parts"))
	}
	if u := r.Untried(); len(u) > 0 && !triedOut() {
		return fmt.Errorf("the drill could not try %s (%s), so it does not show that all of it works; the reason is above", wording.Count(len(u), "part", "parts"), strings.Join(u, ", "))
	}
	return nil
}

// triedOut reports whether this drill is the try-out of this very version
// that an update runs (worksHere). Every whitehat since self-update began asks
// for it as plain "whitehat drill" and takes any failure to mean that the new
// version does not work, which then is never installed by itself again; a part
// that could not be tried says nothing of the kind, so there it does not
// count.
func triedOut() bool {
	n := loadUpdate()
	if elevated() {
		// The note itself where it can be read: the copy for the page lags
		// behind it when writing the copy failed.
		if own, err := loadNote(); err == nil {
			n = own
		}
	}
	return n.To == Version && n.State == upChecking
}

// cmdPCI prints the open findings under the PCI DSS requirements they touch.
func cmdPCI(args []string) error {
	fs := flag.NewFlagSet("pci", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	parse(fs, args)
	if *env == "" {
		return fmt.Errorf("usage: whitehat pci -env <folder>")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	text, err := report.PCI(dir, time.Now().UTC())
	if err != nil {
		return err
	}
	fmt.Print(text)
	return nil
}
