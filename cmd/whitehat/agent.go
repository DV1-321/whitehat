package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/brief"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/decide"
	"whitehat/internal/drill"
	"whitehat/internal/feeds"
	"whitehat/internal/health"
	"whitehat/internal/inquiry"
	"whitehat/internal/investigate"
	"whitehat/internal/llm"
	"whitehat/internal/notify"
	"whitehat/internal/report"
	"whitehat/internal/router"
	"whitehat/internal/rules"
	"whitehat/internal/safefile"
	"whitehat/internal/wording"
)

// reportState is report.AgentState; a name of its own so that the pass of
// the standing program reads the same state a round does.
func reportState(dir string, now time.Time) (agent.State, error) { return report.AgentState(dir, now) }

// feedsAge is when the older of the two core threat-data sources was last
// fetched or checked; zero when one of them was never fetched.
func feedsAge(data string) time.Time {
	metas, _ := feeds.NewStore(data).AllMeta()
	at := map[string]time.Time{}
	for _, m := range metas {
		t := m.FetchedAt
		if m.CheckedAt.After(t) {
			t = m.CheckedAt
		}
		at[m.Source] = t
	}
	oldest := at["kev"]
	if e := at["epss"]; e.Before(oldest) {
		oldest = e
	}
	return oldest
}

// draftedFile lists the decisions a round has already tried to draft a check
// from, so that each is tried once.
const draftedFile = "drafted-from.txt"

// draftFromDecision has the model draft one check from the newest answer "I
// do not expect this" that no round has tried yet. The draft waits for the
// owner like any other; a round approves nothing.
func draftFromDecision(ctx context.Context, env string, opt llm.Options, now time.Time) (did bool, note string, err error) {
	ds, _ := decide.Load(env)
	p := filepath.Join(env, agent.Dir, draftedFile)
	b, _ := os.ReadFile(p)
	// "id" is an answer a draft was made from; "id?" is one attempt that
	// failed (the model was not running, or gave nothing usable). Three of
	// those and it is left be.
	tried, failed := map[string]bool{}, map[string]int{}
	for _, id := range strings.Fields(string(b)) {
		if strings.HasSuffix(id, "?") {
			failed[strings.TrimSuffix(id, "?")]++
		} else {
			tried[id] = true
		}
	}
	mark := func(s string) error {
		safefile.MkdirAll(filepath.Dir(p), 0o750)
		f, err := safefile.Append(p, 0o640)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.WriteString(s + "\n")
		return err
	}
	for i := len(ds) - 1; i >= 0; i-- {
		d := ds[i]
		if d.Verdict != "unexpected" || tried[d.ID] || failed[d.ID] >= 3 || now.Sub(d.At) > 30*24*time.Hour || strings.HasPrefix(d.Key, "custom/") {
			continue
		}
		about := "The owner said they did not expect this. Write a check that would catch the same kind of thing again, on any host of this kind.\nFinding: " + d.Title + "\nDetail: " + d.Detail
		r, _, err := draftRule(ctx, env, opt, d.Host, about, "your answer \"not expected\" on "+d.Key, now)
		if err != nil {
			mark(d.ID + "?")
			return true, "", err
		}
		// Without the mark the next round would draft the same again.
		if merr := mark(d.ID); merr != nil {
			return true, "draft " + r.ID, merr
		}
		return true, "draft " + r.ID, nil
	}
	return false, "", nil
}

// agentNews is "whitehat agent -news": it asks the two sources that say a
// weakness is being used in attacks whether they changed, and runs a round
// when the threat data is newer than the last assessment. With every it keeps
// doing so, and leaves when the program file it was started from was
// replaced, so that the task that starts it starts the new version.
func agentNews(ctx context.Context, dir, data string, every time.Duration, round []string) error {
	if every != 0 && every < time.Minute {
		return fmt.Errorf("-every %s: not below 1m; the sources are asked politely", every)
	}
	exe, _ := os.Executable()
	stamp := func() string {
		st, err := os.Stat(exe)
		if err != nil {
			return ""
		}
		return fmt.Sprint(st.Size(), st.ModTime().UnixNano())
	}
	started := stamp()
	store := feeds.NewStore(data)
	var acted time.Time // the change a round was last run for
	// stirActed is the newest thing in the folder a round was started for.
	// What is there when this program starts is the hourly round's to see.
	stirActed := stirIn(dir, time.Now().Add(stirSettle)).newest()
	// The updaters on the other hosts (remote_fixes: alone) run beside the
	// asking, one pass at a time: an update may take most of an hour, and
	// the sources are asked every few minutes all the same.
	var away chan struct{}
	defer func() {
		if away != nil {
			<-away // an update that is running is not cut off in the middle
		}
	}()
	for {
		if every != 0 {
			select {
			case <-away:
				away = nil
			default:
			}
			if away == nil {
				done := make(chan struct{})
				away = done
				go func() {
					defer close(done)
					updatesAway(ctx, dir, data)
				}()
			}
		}
		// The tripwire on whitehat's own rules is checked as often as the news.
		sealWatch(ctx, dir, false)
		changed, err := store.News(ctx, feeds.UpdateOptions{UserAgent: "whitehat/" + Version})
		if err != nil {
			fmt.Fprintln(os.Stderr, "whitehat agent: news not checked:", err)
		}
		if len(changed) > 0 {
			fmt.Fprintln(os.Stderr, "whitehat agent: new threat data:", strings.Join(changed, ", "))
		}
		// A round only when there is an assessment the new data makes old; a
		// round that failed is not tried again for the same change.
		if st, err := report.AgentState(dir, time.Now().UTC()); err == nil {
			if at := store.Changed(); !st.Assessed.IsZero() && at.After(st.Assessed) && at.After(acted) {
				acted = at
				if err := cmdAgent(ctx, round); err != nil {
					fmt.Fprintln(os.Stderr, "whitehat agent:", err)
				}
			}
		}
		if every == 0 {
			return nil
		}
		// Until the sources are asked again, the folder is looked at every few
		// seconds: a round runs at once for a warning of the live watch, a
		// changed charter or a new inventory (stir.go).
		next := time.After(every)
	wait:
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-next:
				break wait
			case <-time.After(stirEvery):
			}
			if stamp() != started {
				return nil
			}
			now := time.Now()
			s := stirIn(dir, now)
			if do, why := s.due(roundWritten(dir), stirActed, now); do {
				stirActed = s.newest()
				fmt.Fprintln(os.Stderr, "whitehat agent: a round now, because "+why)
				if err := cmdAgent(ctx, round); err != nil {
					fmt.Fprintln(os.Stderr, "whitehat agent:", err)
				}
				// What the round itself wrote into the folder is not news.
				if t := stirIn(dir, time.Now().Add(stirSettle)).newest(); t.After(stirActed) {
					stirActed = t
				}
			}
		}
		if stamp() != started {
			return nil
		}
	}
}

// cmdAgent is "whitehat agent": one round (see internal/agent). It does the
// reading work that is due, by itself, and prints what it needs from the
// owner. It reaches another host, and starts one of whitehat's own tasks,
// only as reach.go says.
func cmdAgent(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data (env WHITEHAT_DATA)")
	model := fs.String("model", envOr("WHITEHAT_MODEL", ""), "the local model for the briefing and for drafting checks (empty: neither)")
	second := fs.String("second", "", "a second local model for the briefing, asked separately")
	ollama := fs.String("ollama", envOr("OLLAMA_HOST_URL", "http://127.0.0.1:11434"), whereHelp)
	noFeeds := fs.Bool("no-feeds", false, "do not fetch threat data in this round (it is the one step that uses the internet)")
	dry := fs.Bool("dry-run", false, "say what the round would do and what it needs, and do nothing")
	show := fs.Bool("show", false, "print the last round again and exit")
	pop := fs.Bool("popup", false, "on Windows, show a message box when this round needs you urgently for something the last round did not; with -news -every, show whitehat's shield by the clock too")
	noReach := fs.Bool("no-reach", false, "in this round, reach no other host and start none of whitehat's own tasks, whatever the charter allows")
	news := fs.Bool("news", false, "only ask CISA and Microsoft whether their lists of weaknesses used in attacks changed, and run a round when they did; nothing is written when they did not")
	every := fs.Duration("every", 0, "with -news: keep running and ask again this often (5m; not below 1m). Without it, -news asks once")
	parse(fs, args)
	if *env == "" {
		return fmt.Errorf("agent needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	if *show {
		r, ok := agent.Last(dir)
		if !ok {
			return fmt.Errorf("no round is recorded in %s yet", filepath.Join(dir, agent.Dir))
		}
		fmt.Print(r.Text())
		return nil
	}
	if *news {
		round := []string{"-env", dir, "-data", *data, "-ollama", *ollama}
		if *model != "" {
			round = append(round, "-model", *model)
		}
		if *second != "" {
			round = append(round, "-second", *second)
		}
		if *pop {
			round = append(round, "-popup")
		}
		if *pop && *every != 0 {
			// On Windows the shield by the clock lives as long as this program:
			// the task that starts it when somebody signs in shows the icon too.
			defer iconAlongside(ctx, dir, *model)()
		}
		return agentNews(ctx, dir, *data, *every, round)
	}
	now := time.Now().UTC()
	if !*dry {
		release, ok := agent.Lock(dir, now)
		if !ok {
			fmt.Fprintln(os.Stderr, "whitehat agent: another round is running in this folder; this one leaves")
			return nil
		}
		defer release()
	}
	if !*dry {
		sealWatch(ctx, dir, *pop)
	}
	c, cerr := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if cerr == nil && !*dry {
		takeInK8s(dir, c, now)
	}
	// whitehat's own scheduled tasks on this computer, read once a round: one
	// that starts another copy or ended with an error is said in the list.
	var self []agent.SelfNote
	tasks, problems, err := selfTasks(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat agent: its own scheduled tasks could not be read:", err)
	} else if lines := health.Local(dir, Version, problems, now); len(lines) > 0 {
		self = []agent.SelfNote{{Lines: lines, Weak: health.Weak(lines), Escalates: health.Escalates(lines)}}
	}
	look := func() (agent.State, error) {
		st, err := report.AgentState(dir, time.Now().UTC())
		st.Self = append(self, st.Self...)
		st.Update = updateTrouble(loadUpdate(), time.Now().UTC())
		if t := followTrouble(dir, time.Now().UTC()); t != "" {
			st.Update = strings.TrimSpace(st.Update + " " + t)
		}
		st.Env, st.FeedsAt, st.FeedsNew = *env, feedsAge(*data), feeds.NewStore(*data).Changed()
		// A host whose inventory an older whitehat made is read again, once
		// for each version of this one.
		for i, h := range st.Hosts {
			st.Hosts[i].Behind = h.ReadBy != "" && collect.CompareDotted(h.ReadBy, Version) < 0 && h.Reach.ReadAs != Version
		}
		if cerr == nil {
			leads(&st, c, loadUpdate(), time.Now().UTC())
		}
		return st, err
	}
	st, err := look()
	if err != nil {
		return err
	}
	round := &agent.Round{At: now, Model: *model, Version: Version}
	step := func(id, why string, run func() error) {
		if *dry {
			fmt.Printf("would: %s, because %s\n", agent.Step{ID: id, OK: true}.Did(), why)
			return
		}
		fmt.Fprintf(os.Stderr, "whitehat agent: %s, because %s\n", id, why)
		s := agent.Step{ID: id, Why: why, OK: true}
		if err := run(); err != nil {
			s.OK, s.Note = false, feeds.Clean(llm.Clip(err.Error(), 200))
		}
		round.Steps = append(round.Steps, s)
		if st2, err := look(); err == nil {
			st = st2
		}
	}
	// Why the live watch here ran no check for a while is looked up before
	// anything is said about it.
	if s, did := explainGaps(ctx, dir, st, *dry, now); did {
		fmt.Fprintf(os.Stderr, "whitehat agent: %s (%s)\n", s.Did(), s.Note)
		round.Steps = append(round.Steps, s)
		if st2, err := look(); err == nil {
			st = st2
		}
	}
	if do, why := agent.NeedFeeds(st); do && !*noFeeds {
		step("feeds", why, func() error { return cmdFeeds(ctx, []string{"update", "-data", *data}) })
	}
	reach := cerr == nil && !*noReach
	// Another host whose inventory is more than a day old is read again, over
	// the SSH access of the person this round runs as, where the charter says
	// scheduled_collection: hosts. Reading assesses, too.
	if reach {
		for _, h := range st.Hosts {
			if do, why := agent.ReadDue(h, now); do {
				name := h.Name
				step("read", why, func() error { return readAway(ctx, dir, *data, name, why, now) })
			}
		}
	}
	// The home router is asked once a day which ports it forwards from the
	// internet (router.go). It only reads, from this computer.
	routerChanged := false
	if do, why := router.Due(dir, now); do && reach {
		step("router", why, func() error {
			var err error
			routerChanged, err = readRouter(ctx, dir, c, time.Now().UTC())
			return err
		})
	}
	if do, why := agent.NeedAssess(st); do || routerChanged {
		if !do {
			why = "the home router's answer changed"
		}
		step("assess", why, func() error { return cmdAssess(ctx, []string{"-env", dir, "-data", *data}) })
	}
	// What whitehat may put right alone here, it puts right on the other
	// hosts where the charter says remote_fixes: alone: the quick protections
	// in the round, the updaters in the standing check for news (updatesAway).
	if reach && awayAllowed(dir, c) {
		if *dry {
			for _, h := range st.Hosts {
				if agent.AwayDue(h, false, now) {
					fmt.Printf("would: look at the protections of %s over SSH and put right what the charter lets whitehat put right alone\n", h.Name)
				}
			}
		} else {
			round.Steps = append(round.Steps, fixAway(ctx, dir, c, st.Hosts, false, now, func(host string) error {
				return readAway(ctx, dir, *data, host, "a protection was put right there", time.Now().UTC())
			})...)
			if st2, err := look(); err == nil {
				st = st2
			}
		}
	}
	// The fixes of open findings that run as you here, or on another host
	// over your SSH access, where the charter says finding_fixes: alone
	// (fixalone.go). Those that change this computer are the hourly task's.
	if reach && c.Rules.FixesFindings() {
		if *dry {
			fmt.Println("would: apply the built-in fixes of open findings that run as you or on another host, because the charter says finding_fixes: alone")
		} else {
			reads := map[string]bool{}
			for _, h := range st.Hosts {
				reads[h.Name] = h.Reads
			}
			if s, did := fixStep(ctx, dir, now, func(host string) error {
				if !reads[host] {
					return nil
				}
				return readAway(ctx, dir, *data, host, "a finding was fixed there", time.Now().UTC())
			}); did {
				round.Steps = append(round.Steps, s)
				if st2, err := look(); err == nil {
					st = st2
				}
			}
		}
	}
	// whitehat's own tasks that start the wrong program are registered again,
	// where the charter says self_repair: alone (retask.go).
	if reach && c.Rules.SelfRepair == "alone" && sealGate(dir) == nil {
		if did := retask(ctx, dir, tasks, problems, collect.Elevated(), *dry, now); len(did) > 0 {
			round.Steps = append(round.Steps, did...)
		}
	}
	// whitehat's own tasks on this computer that have stopped are started.
	if reach {
		if did := revive(ctx, dir, tasks, problems, st, *dry, now); len(did) > 0 {
			round.Steps = append(round.Steps, did...)
		}
	}
	// whitehat's own collector inside a cluster is moved to this version,
	// where the charter says cluster_collector: update (cluster.go).
	if reach {
		if s, did := updateCluster(ctx, dir, c, st.Hosts, *noFeeds, *dry, now); did {
			round.Steps = append(round.Steps, s)
		}
	}
	// whitehat's own program files are compared with the published release.
	if reach {
		if s, did := selfStep(ctx, dir, *dry, now); did {
			round.Steps = append(round.Steps, s)
		}
	}
	opt := modelIn(dir, *ollama, *model)
	if do, why := agent.NeedBrief(st, *model != ""); do {
		step("brief", why, func() error {
			text, err := briefNow(ctx, dir, opt, modelIn(dir, *ollama, *second), brief.Max, 10*time.Minute)
			if err == nil {
				fmt.Fprintln(os.Stderr, text)
			}
			return err
		})
	}
	if *model != "" && !*dry && len(rules.Drafts(dir)) < 5 {
		// At most one draft a round, and none while five already wait: the
		// owner reads every one.
		if did, note, err := draftFromDecision(ctx, dir, opt, now); did {
			s := agent.Step{ID: "draft", Why: "you answered \"I do not expect this\" on a finding", OK: err == nil, Note: note}
			if err != nil {
				s.Note = feeds.Clean(llm.Clip(err.Error(), 200))
			}
			round.Steps = append(round.Steps, s)
		}
	}
	// Cases: open one for a host that shows a likely compromise, and
	// mark what the folder shows was done. The first round also notes the
	// charter's rules, so a later one can say that they changed.
	if !*dry {
		// The steps above took time, and an assessment this round made is
		// dated after the round began: read the clock again, or what follows
		// would pass that assessment over as one from the future.
		now = time.Now().UTC()
		opened, marked, err := report.SyncCases(dir, now)
		for _, id := range opened {
			round.Steps = append(round.Steps, agent.Step{ID: "case", Why: "a host shows the signs of a likely compromise", OK: true, Note: id})
		}
		if marked > 0 {
			round.Steps = append(round.Steps, agent.Step{ID: "follow", Why: "a case is open", OK: true})
		}
		if err != nil {
			round.Steps = append(round.Steps, agent.Step{ID: "case", Why: "a host shows the signs of a likely compromise", OK: false, Note: feeds.Clean(llm.Clip(err.Error(), 200))})
		}
		// Lines of inquiry: questions the briefing left open are followed from
		// round to round. With a model, it looks again where a newer inventory
		// has arrived; without one, lines are only opened and closed.
		{
			var ask investigate.Ask
			if *model != "" {
				ask = asker(opt)
			}
			ictx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			res, err := report.SyncInquiries(ictx, dir, *model, ask, now)
			cancel()
			if err != nil {
				round.Steps = append(round.Steps, agent.Step{ID: "inquiry", Why: "a question is not settled", OK: false, Note: feeds.Clean(llm.Clip(err.Error(), 200))})
			} else if res.Opened+res.Looked+res.Closed > 0 {
				round.Steps = append(round.Steps, agent.Step{ID: "inquiry", Why: "a question is not settled", OK: true,
					Note: fmt.Sprintf("%d opened, %d looked at again, %d closed", res.Opened, res.Looked, res.Closed)})
			}
		}
		// Closer looks: write down the ones the assessment and the live watch's
		// gaps call for, and keep the answers that inventories brought.
		if asked, answered, err := report.SyncLooks(dir, now); err != nil {
			round.Steps = append(round.Steps, agent.Step{ID: "look", Why: "something it read calls for a closer look at a host", OK: false, Note: feeds.Clean(llm.Clip(err.Error(), 200))})
		} else {
			if asked > 0 {
				round.Steps = append(round.Steps, agent.Step{ID: "look", Why: "something it read calls for a closer look at a host", OK: true, Note: fmt.Sprintf("%d asked", asked)})
			}
			if answered > 0 {
				round.Steps = append(round.Steps, agent.Step{ID: "answer", Why: "an inventory brought it", OK: true, Note: fmt.Sprintf("%d answered", answered)})
			}
		}
		// What happens regularly between the hosts: remembered, and said when
		// it changes.
		if n, err := report.SyncHabits(dir, now); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat agent: what happens regularly was not noted:", err)
		} else if n > 0 {
			round.Steps = append(round.Steps, agent.Step{ID: "habit", Why: "the newest inventory shows it", OK: true, Note: fmt.Sprintf("%d changed", n)})
		}
		// One phone message when the backups of this computer stopped.
		if s, ok := tellBackups(ctx, dir, now); ok {
			round.Steps = append(round.Steps, s)
		}
		// The bill of materials of each host, kept as the newest inventory has it.
		if list, err := report.SyncSBOM(dir, "", Version, now); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat agent: the bill of materials was not written:", err)
		} else {
			n := 0
			for _, s := range list {
				if s.Written {
					n++
				}
			}
			if n > 0 {
				round.Steps = append(round.Steps, agent.Step{ID: "sbom", Why: "an inventory lists other software than the file said", OK: true, Note: fmt.Sprintf("%d written", n)})
			}
		}
		// Which open weaknesses are on the list of those used in attacks: noted
		// each round, so the next one can say which are new there.
		if err := report.SyncExploited(dir, now); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat agent: the note of exploited weaknesses was not written:", err)
		}
		// The drill: a made-up attack through the same code, once a week and
		// after every new version.
		last, had := agent.LastDrill(dir)
		if do, why := agent.NeedDrill(last, had, Version, now); do {
			d := drill.Run("", now)
			missed, untried := len(d.Failed()), len(d.Untried())
			s := agent.Step{ID: "drill", Why: why, OK: missed+untried == 0}
			switch {
			case missed > 0:
				s.Note = fmt.Sprintf("%d of %d parts did not do their part", missed, len(d.Checks))
			case untried > 0:
				s.Note = fmt.Sprintf("%d of %d parts could not be tried; the next round tries again", untried, len(d.Checks))
			}
			if *model != "" {
				// The same planted text, shown to the model this round uses.
				mctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
				m := drill.Model(mctx, *model, asker(opt), time.Now().UTC())
				cancel()
				fmt.Fprintln(os.Stderr, "whitehat agent: the drill:", m.Text())
				if m.State == "fooled" && s.OK {
					s.Note = "words planted in a made-up attack misled the model " + feeds.Clean(llm.Clip(*model, 60)) + "; an opinion changes nothing, but read those of this model with care"
				}
			}
			if err := agent.SaveDrill(dir, d.Record(Version)); err != nil {
				s.OK, s.Note = false, feeds.Clean(llm.Clip(err.Error(), 200))
			}
			round.Steps = append(round.Steps, s)
		}
		if _, ok := agent.SeenCharter(dir); !ok {
			if c, err := charter.Load(filepath.Join(dir, "CHARTER.md")); err == nil && agent.AcceptCharter(dir, c, now) == nil {
				round.Steps = append(round.Steps, agent.Step{ID: "charter", Why: "no round had noted them yet", OK: true})
			}
		}
	}
	if *dry {
		st.Env = *env
		for i, n := range agent.Needs(st, *model != "") {
			fmt.Printf("needs %d: %s\n", i+1, n.Text)
		}
		fmt.Println("Nothing was done.")
		return nil
	}
	before, hadRound := agent.Last(dir)
	if len(round.Steps) > 0 || !st.Assessed.IsZero() {
		// Before the first assessment there is no overview to write, and that
		// is not a step that failed: the list below asks for the first inventory.
		if _, err := report.WriteDashboard(dir, time.Now().UTC()); err != nil && len(round.Steps) > 0 && !errors.Is(err, report.ErrNoAssessment) {
			round.Steps = append(round.Steps, agent.Step{ID: "overview", Why: "the round changed what it shows", OK: false, Note: feeds.Clean(llm.Clip(err.Error(), 200))})
		}
	}
	if st2, err := look(); err == nil {
		st = st2
	}
	round.Needs = agent.Needs(st, *model != "")
	if err := round.Save(dir); err != nil {
		return err
	}
	// The overview shows the round, so it is written once more with it.
	report.WriteDashboard(dir, time.Now().UTC())
	fmt.Print(round.Text())
	var had []agent.Need
	if hadRound {
		had = before.Needs
	}
	if n := agent.Urgent(had, round.Needs); n > 0 {
		// Fixed words and a count: nothing read from a host goes into the
		// message or the box. The message goes only when the charter says
		// notifications: urgent and the owner set an address.
		tellAway(ctx, dir, notify.Urgent, n)
		if *pop {
			messageBox("whitehat needs you", fmt.Sprintf("whitehat has %s for you that were not there an hour ago. Open the overview (whitehat ui) and read the list of the agent, or run: whitehat agent -show", wording.Count(n, "urgent thing", "urgent things")))
		}
	}
	return nil
}

// cmdInquiries is "whitehat inquiries": the questions the agent follows from
// round to round (internal/inquiry). It only reads.
func cmdInquiries(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("inquiries", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	show := fs.String("show", "", "print one line of inquiry in full, by its id")
	parse(fs, args)
	if *env == "" {
		return fmt.Errorf("inquiries needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	lines := inquiry.Load(*env)
	if *show != "" {
		for _, l := range lines {
			if l.ID == *show {
				fmt.Print(l.Text())
				return nil
			}
		}
		return fmt.Errorf("there is no line of inquiry %q in %s", *show, *env)
	}
	if len(lines) == 0 {
		fmt.Println("The agent follows no question. It opens a line of inquiry when a briefing could not settle a finding.")
		return nil
	}
	for _, l := range lines {
		state := "followed"
		if !l.Open() {
			state = "ended " + l.Closed.Local().Format("2006-01-02") + ": " + inquiry.Outcome(l.Outcome)
		}
		fmt.Printf("%s  [%s] %s\n    opened %s, %s, %s\n", l.ID, l.Host, l.Title, l.Opened.Local().Format("2006-01-02"), wording.Count(len(l.Looks), "look", "looks"), state)
	}
	fmt.Printf("\nOne in full: whitehat inquiries -env %s -show <id>\n", wording.Arg(*env))
	return nil
}
