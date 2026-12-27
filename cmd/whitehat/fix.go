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

	"whitehat/internal/admindir"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/decoy"
	"whitehat/internal/fix"
	"whitehat/internal/llm"
	"whitehat/internal/progress"
	"whitehat/internal/remediate"
	"whitehat/internal/report"
	"whitehat/internal/wording"
)

// cmdFix applies what one finding offers: its built-in fixes, or the built-in
// fix a local model picked and a person approved. See internal/fix for the rules.
func cmdFix(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("fix", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder): its charter decides what is allowed, and the log is kept there")
	key := fs.String("key", "", "the finding to fix, by its key (see -list)")
	list := fs.Bool("list", false, "list the open findings and what whitehat could do about each; with -undo: the fixes there are to take back")
	undo := fs.Bool("undo", false, "take a fix back, and leave it so until you ask for it again: with -id one fix whitehat made (-undo -list names them), with -key those of one finding, with -proposal one a model chose")
	id := fs.String("id", "", "with -undo: the fix to take back, as -undo -list names it")
	taken := fs.Bool("taken-back", false, "print the fixes of this computer that were taken back on it, for the whitehat of another computer that looks after this one; changes nothing")
	propose := fs.Bool("propose", false, "with -key: for a finding with no built-in fix, ask the local model to pick one of whitehat's built-in fixes; nothing runs")
	proposal := fs.String("proposal", "", "apply the built-in fix a model picked, by its ID")
	sha := fs.String("sha", "", "with -proposal: the SHA-256 printed with what you read; with -key of the finding about the decoy list: the SHA-256 of the list as the page showed it")
	model := fs.String("model", envOr("WHITEHAT_MODEL", ""), "with -propose: the local model")
	ollama := fs.String("ollama", envOr("OLLAMA_HOST_URL", "http://127.0.0.1:11434"), whereHelp)
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	pause := fs.Bool("pause", false, "wait for Enter before exiting (used when started from the button page)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data, for the assessment that follows a fix on this computer")
	noCheck := fs.Bool("no-recheck", false, "after a fix, do not read the host again and assess; the finding then stays as it was until the next collection")
	prog := fs.Bool("progress", false, "keep the note the button page shows as a progress bar (used when started from the page)")
	commands := fs.Bool("commands", false, "with -key: print the exact commands the fix would run, and change nothing")
	all := fs.Bool("all", false, "fix every open finding whose built-in fix can start without a further question, one after the other, then read each host again and say what is left")
	part := fs.String("part", "", "with -all: admin (only what needs administrator rights on this computer) or here (only what runs as you, or on other hosts over SSH); used by the button page")
	more := fs.Bool("more", false, "with -all -progress: another part follows, so the page's note is left open (used by the button page)")
	parse(fs, args)
	// tr is the progress note, once the fix is known; nil without -progress.
	// noteDir is where the page's note is, once known.
	var tr *progress.Tracker
	noteDir := ""
	defer func() {
		switch {
		case err == nil:
		case tr != nil:
			tr.End(progress.Failed, "This did not work: "+plainError(err))
		case *prog && noteDir != "":
			progress.Fail(noteDir, "This did not work: "+plainError(err))
		}
	}()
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
	if *taken {
		remediate.WriteTaken(os.Stdout, remediate.TakenHere())
		return nil
	}
	if *env == "" {
		return fmt.Errorf("fix needs -env: the charter there decides what whitehat may change")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	noteDir = dir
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
	// lacks is the answer when only administrator rights are missing.
	lacks := func() error {
		return needsAdmin("changing this computer needs administrator rights", fs, map[string]string{"env": dir, "data": wholePath(dataOf(*data, dir))})
	}
	elevated := func(p *fix.Plan) error {
		if p.AsYou {
			if collect.Elevated() && !p.RunsAnywhere() {
				return fmt.Errorf("this fix runs only as you, without administrator rights: start it from an ordinary window, not one opened as administrator, or press Fix this on whitehat's page")
			}
			return nil
		}
		if p.Local && !collect.Elevated() {
			return lacks()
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
		var err error
		switch {
		case *noCheck:
			fmt.Println("\nCollect from " + p.Host.Name + " and assess again to see the finding clear.")
		case p.Local:
			err = recheckAfter(ctx, dir, dataOf(*data, dir), tr)
		default:
			err = recheckOtherAfter(ctx, dir, dataOf(*data, dir), "after a fix", p.Host.Name, tr)
		}
		finish(tr, dir, p, *noCheck, err)
	}
	track := func(p *fix.Plan) {
		if !*prog {
			return
		}
		steps := []string{progress.Fix, progress.Check}
		switch {
		case p.AsYou:
			steps = []string{progress.Fix}
		case p.Local:
			steps = []string{progress.Approve, progress.Fix, progress.Check}
		}
		of := p.Finding.Key
		if *undo {
			of = progress.UndoKey(*id + *key)
		}
		tr = progress.Open(dir, p.Finding.Title, p.Host.Name, of, steps)
		tr.At(progress.Fix, "Fixing on "+p.Host.Name+".")
		opt.Step = func(i, n int, s fix.Step) { tr.Item(i, n, s.Title) }
	}

	switch {
	case *all:
		if *key != "" || *id != "" || *proposal != "" || *undo || *list || *propose {
			return fmt.Errorf("-all goes by itself: it takes no -key, -proposal, -undo, -list or -propose")
		}
		if *part == "admin" && !collect.Elevated() {
			return lacks()
		}
		left, err := fixAll(ctx, dir, dataOf(*data, dir), allOptions{Part: *part, Yes: *yes, NoCheck: *noCheck, Prog: *prog, More: *more})
		if err != nil || left == 0 {
			return err
		}
		// What needs administrator rights goes on in a start that has them.
		// Where nobody can approve one, the list above has said what is left.
		rest := needsAdmin(leftWords(left), fs, map[string]string{"env": dir, "data": wholePath(dataOf(*data, dir)), "part": "admin"})
		if e := withAdmin(rest); e != rest {
			return e
		}
		return nil

	case *id != "" && (!*undo || *key != "" || *proposal != ""):
		return fmt.Errorf("-id names a fix to take back: use it with -undo alone")

	case *list && *undo:
		undoList(dir, local)
		return nil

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
				fmt.Printf("  you said you expect this (%s): not counted as open\n", d.At.Local().Format("2006-01-02"))
			}
			if at, ok := fixed[f.Key]; ok {
				fmt.Printf("  fixed by whitehat %s: not counted as open; the next collection from %s confirms it\n", at.Local().Format("2006-01-02 15:04"), f.Host)
				continue
			}
			if report.Waiting(dir, f, now) != "" {
				fmt.Println("  nothing newer to install yet: it waits on the programs' makers")
				continue
			}
			if f.FixesPartial {
				fmt.Println("  the built-in fix covers part of this finding; the rest is by hand")
			}
			switch {
			case p.DecoyList && p.Blocked == "":
				fmt.Println("  can do: show the decoy list, and keep it if you set those decoys up")
			case p.NoFix:
				fmt.Println("  no built-in fix; by hand, or: whitehat fix -env " + wording.Arg(*env) + " -propose -key " + f.Key)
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
			return lacks()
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
		track(p)
		if err := elevated(p); err != nil {
			return err
		}
		if err := confirm(pr.Describe(p)); err != nil {
			return err
		}
		out, err := pr.Run(ctx, dir, local, opt)
		fmt.Print(out)
		tr.Log(out)
		if err != nil {
			return err
		}
		if remediate.Undoable(pr.Kind, pr.Target) {
			fmt.Printf("\nTo undo it: whitehat fix -env %s -undo -proposal %s\n", wording.Arg(*env), pr.ID)
		}
		after(p)
		return nil

	case *key == "" && *id == "":
		if *undo {
			return fmt.Errorf("say which fix with -id, or which finding with -key; -undo -list names the fixes there are to take back")
		}
		return fmt.Errorf("say which finding with -key, or use -list")

	case *propose:
		if *model == "" {
			return fmt.Errorf("-propose needs -model (or WHITEHAT_MODEL)")
		}
		lopt := modelIn(dir, *ollama, *model)
		pick := func(ctx context.Context, request string, choices []llm.Choice) ([]string, error) {
			return llm.Pick(ctx, lopt, request, choices, 1)
		}
		pr, p, err := fix.Suggest(ctx, dir, *key, local, *model, pick, now)
		if err != nil {
			return err
		}
		fmt.Print(pr.Describe(p))
		fmt.Printf("\nTo apply exactly this fix: whitehat fix -env %s -proposal %s -sha %s\n", wording.Arg(*env), pr.ID, pr.SHA256)
		return nil
	}

	find, of := fix.For, *key
	switch {
	case *id != "":
		find, of = fix.ForMade, *id
	case *undo:
		find = fix.ForUndo
	}
	p, err := find(dir, of, local)
	if err != nil {
		return err
	}
	// -commands only prints, so it also answers where the charter lets
	// whitehat change nothing: the steps are there to be read.
	if *commands && p.DecoyList {
		fmt.Println("The fix for: " + p.Finding.Title + "\nIt runs no commands of its own: it shows you the decoy list and, when you agree, keeps exactly that list. To look it over: whitehat decoy review")
		return nil
	}
	if *commands && len(p.Steps) > 0 && !p.NoFix {
		if p.Blocked != "" {
			fmt.Println("whitehat would not run these now: " + p.Blocked + "\n")
		}
		fmt.Print("The exact commands of the fix for: " + p.Finding.Title + "\nThey run in " + shellOf(p.Host.OS) + " on " + p.Where() + ". Nothing was run now.\n\n" + p.Commands())
		return nil
	}
	if why := refusal(p, *undo); why != "" {
		return fmt.Errorf("%s", why)
	}
	if *commands {
		fmt.Print("The exact commands of the fix for: " + p.Finding.Title + "\nThey run in " + shellOf(p.Host.OS) + " on " + p.Where() + ". Nothing was run now.\n\n" + p.Commands())
		return nil
	}
	if p.DecoyList {
		if *undo {
			return fmt.Errorf("there is nothing to undo: keeping the decoy list changed nothing on the computer. To take the decoys away: whitehat decoy remove")
		}
		track(p)
		if !p.Local {
			// Another host's list: the page showed it and carries its sum; the
			// whitehat installed there keeps it while it is still that.
			if *sha == "" {
				return fmt.Errorf("the decoy list of %s is looked over on whitehat's page (Fix this on the finding), which shows it and keeps exactly what it showed; or on %s itself: whitehat decoy review", p.Host.Name, p.Host.Name)
			}
			tr.At(progress.Fix, "Keeping the decoy list you looked over, on "+p.Host.Name+".")
			out, err := remoteRun(p.Dest)(ctx, decoy.RemoteKeep, strings.ToLower(*sha))
			if err == nil {
				err = decoy.RemoteKept(p.Host.Name, out)
			}
			if err != nil {
				return err
			}
			fmt.Println("The decoy list of " + p.Host.Name + " is whitehat's own now, and only administrators can change it.")
			tr.Log("The decoy list of " + p.Host.Name + " was kept as you saw it, where only administrators can change it.")
			after(p)
			return nil
		}
		if err := elevated(p); err != nil {
			return err
		}
		tr.At(progress.Fix, "Keeping the decoy list you looked over.")
		if err := keepDecoyList(decoy.ListPath(), *sha); err != nil {
			return err
		}
		fmt.Println("The decoy list is whitehat's own now, and only administrators can change it.")
		tr.Log("The decoy list was kept as you saw it, where only administrators can change it.")
		after(p)
		return nil
	}
	track(p)
	if err := elevated(p); err != nil {
		return err
	}
	if *undo {
		return undoRun(ctx, dir, dataOf(*data, dir), p, opt, tr, *noCheck)
	}
	if err := confirm(p.Describe()); err != nil {
		return err
	}
	results, err := p.Apply(ctx, opt)
	if err != nil {
		return err
	}
	fmt.Print(fix.Lines(results))
	tr.Log(fix.Lines(results))
	if p.AsYou && p.RunsAnywhere() {
		// whitehat's own code looked again after the change and kept what it
		// found (the router's list): assessing shows at once how it stands.
		if failedAll(results) {
			if partDone(results) {
				tr.End(progress.Part, "Only part of this worked. The details say what was done and what is left; Undo puts back what was changed.")
			} else {
				tr.End(progress.Failed, "This did not work. Nothing was changed that whitehat could confirm; the details say what each step found.")
			}
		}
		finish(tr, dir, p, *noCheck, cmdAssess(ctx, []string{"-env", dir, "-data", dataOf(*data, dir)}))
		return notFixed(results, *prog)
	}
	if p.AsYou {
		// Reading the computer again needs administrator rights, which this
		// fix does not have; its step checked its own work, and the log
		// shows the finding as fixed until the next collection confirms it.
		fmt.Println("\nThe finding goes away the next time whitehat reads " + p.Host.Name + ".")
		endAsYou(tr, p, results)
		return nil
	}
	if failedAll(results) {
		tr.End(progress.Failed, "This did not work on "+p.Host.Name+". Nothing was changed that whitehat could confirm; the details say what each step found.")
	}
	after(p)
	return notFixed(results, *prog)
}

// notFixed is how a fix of which no step got anywhere ends: with errFound,
// so that a script sees from the exit code what the lines above said in
// words. The page reads the progress note instead, and a start for the page
// ends as it always did.
func notFixed(results []remediate.Result, forPage bool) error {
	if failedAll(results) && !forPage {
		return errFound
	}
	return nil
}

// keepDecoyList keeps the decoy list of this computer as whitehat's own. With
// sum (the page) the person was shown the list there, and it is kept only
// while it is still exactly that; without, it is shown here and TRUST asked
// for, as "whitehat decoy review" does.
func keepDecoyList(list, sum string) error {
	if sum == "" {
		return trustDecoyList(list, bufio.NewReader(os.Stdin))
	}
	if err := admindir.Ensure(filepath.Dir(list)); err != nil {
		return err
	}
	if decoy.Untrusted(list) == "" {
		return nil
	}
	// What the person was shown is what is written: the records come from
	// the one read whose sum matched, and the file is not read again.
	recs, err := decoy.LoadShown(list, sum)
	if err != nil {
		return err
	}
	if err := decoy.Adopt(list, recs); err != nil {
		return err
	}
	if why := decoy.Untrusted(list); why != "" {
		return fmt.Errorf("%s was written again, and still %s", list, why)
	}
	return nil
}

// failedAll reports whether no step of a fix got anywhere.
func failedAll(results []remediate.Result) bool {
	for _, r := range results {
		switch r.State {
		case "fixed", "ok", "skip", "stuck", "left", remediate.Held: // stuck, left and held are said as such, and are no failure
			return false
		}
	}
	return len(results) > 0
}

// partDone reports whether a step that failed did change something first.
func partDone(results []remediate.Result) bool {
	for _, r := range results {
		if r.Part {
			return true
		}
	}
	return false
}

// finish says on the progress note how a fix ended, in one plain line. A
// note that already ended (the fix itself failed) is left as it is.
func finish(tr *progress.Tracker, dir string, p *fix.Plan, noCheck bool, checked error) {
	switch {
	case tr == nil || tr.Ended():
	case noCheck:
		tr.End(progress.Unchecked, "The change was made. whitehat sees whether it worked the next time it reads "+p.Host.Name+".")
	case checked != nil:
		tr.End(progress.Unchecked, "The change was made, but whitehat could not read "+p.Host.Name+" again to see whether it worked: "+plainError(checked))
	default:
		if _, still := hostFindings(dir, p.Host.Name)[p.Finding.Key]; still {
			tr.End(progress.Part, "whitehat made the change, but "+p.Host.Name+" still shows the problem. The details say what each step found.")
		} else {
			tr.End(progress.Fixed, "whitehat read "+p.Host.Name+" again and the problem is gone.")
		}
	}
}

// endAsYou says on the progress note how a fix that ran as the person ended:
// by what its step found when it checked the computer afterwards.
func endAsYou(tr *progress.Tracker, p *fix.Plan, results []remediate.Result) {
	if tr == nil || tr.Ended() {
		return
	}
	for _, r := range results {
		switch r.State {
		case "fixed", "ok", remediate.Held:
		case "skip":
			tr.End(progress.Refused, "Nothing was changed: "+plainError(fmt.Errorf("%s", r.Detail)))
			return
		default:
			why := r.Detail
			if _, after, ok := strings.Cut(why, "the fix failed: "); ok {
				why = after
			}
			tr.End(progress.Failed, "This did not work: "+plainError(fmt.Errorf("%s", why)))
			return
		}
	}
	tr.End(progress.Fixed, "whitehat checked "+p.Host.Name+" and the problem is gone. The finding goes away the next time whitehat reads "+p.Host.Name+".")
}

// plainError is an error as one sentence.
func plainError(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if s != "" {
		s = strings.ToUpper(s[:1]) + s[1:]
	}
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// shellOf names what runs a fix's commands on a system.
func shellOf(os string) string {
	if os == "windows" || os == "" {
		return "Windows PowerShell"
	}
	return "the shell (sh)"
}

// undoEnd is how an undo ends, from the lines it printed: as one that did
// not work when it had steps and none of them went back.
func undoEnd(lines []string) error {
	for _, l := range lines {
		if strings.HasPrefix(l, "[undone]") {
			return nil
		}
	}
	if len(lines) > 0 {
		return errFound
	}
	return nil
}

// refusal is why a fix, or its undo, is not run, or "" when it is. An undo
// on this computer is the owner's under every setting: "only report" stops
// whitehat from changing things, not a person from taking a change back.
func refusal(p *fix.Plan, undo bool) string {
	if undo && p.Local && p.Charter != nil && p.Charter.Rules.AutoActions == "none" {
		return ""
	}
	return p.Blocked
}
