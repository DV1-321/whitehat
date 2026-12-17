package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/feeds"
	"whitehat/internal/fix"
	"whitehat/internal/health"
	"whitehat/internal/notify"
	"whitehat/internal/safefile"
	"whitehat/internal/selfcheck"
	"whitehat/internal/snapshot"
	"whitehat/internal/watch"
)

// whitehat installs its own newer releases, and takes one back that does not
// work. The hourly task with administrator rights does it where the charter
// says self_update: alone (as soon as a release is seen) or follow (only after
// another computer of the charter has run that release for a day without
// trouble); a person does it with "whitehat update -apply" or the page.
//
// What it keeps to:
//   - only a release whose list of hashes the owner signed for that version
//     (internal/relsign) is installed, and only a newer one;
//   - before anything is changed, the setup program of the version that runs
//     now is put by, so there is always something to go back to. Without it
//     there is no update;
//   - the whitehat that ran the update, which is the old one, checks the new
//     one: its file, that it starts, passes the drill and reads the charter,
//     and that the live watch and a round of the agent run under it;
//   - a version that fails is taken back and never tried again by itself.
//
// Its notes and the two setup programs are in whitehat's own folder, where
// only administrators write.

const (
	updateFile   = "update.json"
	previousFile = "previous-setup.exe"
	// soak is how long another computer must have run a release before one
	// that follows installs it.
	soak = 24 * time.Hour
	// soakFresh is how old the last word of that computer may be.
	soakFresh = 72 * time.Hour
	// updateTries is how often a release whose install did not finish is tried
	// every six hours; then the owner is told, and it is tried once a day.
	updateTries = 3
)

// How long the checks of a new version wait; a test shortens them.
var (
	watchWait  = 5 * time.Minute
	roundWait  = 20 * time.Minute
	updatePoll = 5 * time.Second
)

// updateNote is the note of the last update.
type updateNote struct {
	From  string    `json:"from"`
	To    string    `json:"to"`
	At    time.Time `json:"at"`
	State string    `json:"state"` // installing, checking, done, undone, failed
	Why   string    `json:"why,omitempty"`
	Tries int       `json:"tries,omitempty"`
	// Previous is the hash of the setup program put by, that of From.
	Previous string `json:"previous_sha256,omitempty"`
	// Watched: the live watch ran before the update. Rounds: so did the
	// agent's round, and its last run had not failed.
	Watched bool `json:"watched,omitempty"`
	Rounds  bool `json:"rounds,omitempty"`
	// Never are the versions that were taken back.
	Never []string `json:"never,omitempty"`
}

func loadUpdate() updateNote {
	var n updateNote
	dir := adminDir()
	if dir == "" {
		return n
	}
	p := filepath.Join(dir, updateFile)
	if st, err := os.Lstat(p); err != nil || st.Size() > 1<<16 || adminProblem(p) != "" {
		return n
	}
	b, err := os.ReadFile(p)
	if err != nil || json.Unmarshal(b, &n) != nil || n.From != "" && !selfcheck.Released(n.From) || n.To != "" && !selfcheck.Released(n.To) {
		return updateNote{}
	}
	n.Never = slices.DeleteFunc(n.Never, func(v string) bool { return !selfcheck.Released(v) })
	return n
}

func saveUpdate(n updateNote) error {
	dir := adminDir()
	if dir == "" {
		return fmt.Errorf("Windows does not say where its ProgramData folder is")
	}
	if err := adminEnsure(dir); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(n, "", "  ")
	return safefile.Write(filepath.Join(dir, updateFile), append(b, '\n'), 0o644)
}

// soaked reports whether another computer of the charter has run version for
// a day without trouble, going by the inventories its own whitehat wrote.
func soaked(dir, version string, now time.Time) bool {
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil {
		return false
	}
	local := fix.LocalHost(dir, c, now)
	hist, _, _ := snapshot.LoadHistory(filepath.Join(dir, "inventory"), now)
	ran := func(s *snapshot.Snapshot) bool {
		for _, r := range s.Rows(health.Table) {
			if r["kind"] == "version" {
				return r["value"] == version
			}
		}
		return false
	}
	for _, h := range c.Hosts {
		list := hist[h.Name]
		if h.Name == local || len(list) == 0 {
			continue
		}
		last := list[len(list)-1]
		if !ran(last) || now.Sub(last.CollectedAt) > soakFresh {
			continue
		}
		if lines := health.Remote(last.Rows(health.Table), last.CollectedAt); len(lines) > 0 && !health.Weak(lines) {
			continue
		}
		first := last
		for i := len(list) - 1; i >= 0 && ran(list[i]); i-- {
			first = list[i]
		}
		if last.CollectedAt.Sub(first.CollectedAt) >= soak {
			return true
		}
	}
	return false
}

// notYet says why the newer release v should not be installed by itself now,
// or "" when it should.
func notYet(dir, v, rule string, n updateNote, now time.Time) string {
	switch {
	case rule != "alone" && rule != "follow":
		return "the charter does not let whitehat update itself (self_update)"
	case slices.Contains(n.Never, v):
		return "it was installed before, did not work here and was taken back"
	case n.To == v && n.State == "failed" && !n.At.After(now) && now.Sub(n.At) < agent.ReachRetry:
		return "the last try did not finish (" + n.Why + "); it tries again within six hours"
	case n.To == v && n.State == "failed" && !n.At.After(now) && n.Tries >= updateTries && now.Sub(n.At) < agent.Day:
		return fmt.Sprintf("%d tries did not finish (the last: %s); it now tries once a day", n.Tries, n.Why)
	case rule == "follow" && !soaked(dir, v, now):
		return "no other computer of the charter is known to have run it for a day without trouble yet"
	}
	return ""
}

// busy reports whether an update that began a short while ago has not ended:
// another run of whitehat is at it. The hourly task is ended after an hour, so
// one that began before that was interrupted.
func (n updateNote) busy(now time.Time) bool {
	return (n.State == "installing" || n.State == "checking") && now.Sub(n.At) < 75*time.Minute && !n.At.After(now)
}

// isInstalled reports whether the whitehat that is running is the installed
// copy: only that one updates itself.
func isInstalled() bool {
	exe, err := selfExe()
	want := installedCopy()
	return err == nil && want != "" && strings.EqualFold(filepath.Clean(exe), filepath.Clean(want))
}

// ownReleases is the newest release by a list that only administrators can
// change, fetched at most every six hours: what runs with administrator rights
// does not go by the list in the account's own folder.
func ownReleases(ctx context.Context, now time.Time) (version string, ok bool) {
	dir := adminDir()
	if dir == "" || adminEnsure(dir) != nil {
		return "", false
	}
	st := feeds.NewStore(filepath.Join(dir, "feeds"))
	if now.Sub(st.ReleasesAt()) > agent.ReachRetry || st.ReleasesAt().After(now) {
		if err := fetchReleases(ctx, st); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat: the list of its releases could not be fetched:", feeds.Clean(err.Error()))
		}
	}
	v, _, ok := st.NewerRelease(Version)
	return v, ok
}

// fetchReleases fetches the list of releases; a test puts its own here.
var fetchReleases = func(ctx context.Context, st *feeds.Store) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	_, err := st.Fetch(ctx, feeds.ReleaseSource(), "whitehat/"+Version)
	return err
}

// selfUpdate is the hourly task's part, with administrator rights. It returns
// true when it changed whitehat: the program that called it is then no longer
// the installed one and should end.
func selfUpdate(ctx context.Context, dir, rule string, now time.Time) bool {
	if thisOS != "windows" || !elevated() || !selfcheck.Released(Version) || !isInstalled() {
		return false
	}
	n := loadUpdate()
	if n.busy(now) {
		return false
	}
	if n.State == "installing" || n.State == "checking" {
		// The computer went down in the middle of an update, or the task was
		// ended. Whichever version is installed now goes on from there.
		if n.To == Version {
			fmt.Fprintln(os.Stderr, "whitehat: the update to "+Version+" was interrupted before it was checked; checking it now.")
			finishUpdate(ctx, dir, n, nil, now)
			return true
		}
		n.State, n.Why = "failed", "it was interrupted"
		if err := saveUpdate(n); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat: could not note the update:", err)
			return false
		}
	}
	if rule == "off" {
		return false
	}
	version, ok := ownReleases(ctx, now)
	if !ok {
		return false
	}
	if why := notYet(dir, version, rule, n, now); why != "" {
		fmt.Fprintln(os.Stderr, "whitehat: release "+version+" is published, and is not installed by itself now: "+why+".")
		return false
	}
	fmt.Fprintln(os.Stderr, "whitehat: installing its release "+version+" by itself, because the charter says self_update: "+rule)
	changed, err := installRelease(ctx, dir, version, n, now)
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: the update did not go through:", err)
	}
	return changed
}

// putBy keeps the setup program of the version that runs now, as the way back.
// The copy beside the program is used when it is the published one; otherwise
// it is downloaded again.
func putBy(ctx context.Context) (sha string, err error) {
	sums, unsigned, err := signedSums(ctx, Version)
	if err != nil {
		return "", err
	}
	if unsigned != "" {
		return "", fmt.Errorf("the list of hashes of release %s cannot be trusted: %s", Version, unsigned)
	}
	want, err := setupSum(Version, sums)
	if err != nil {
		return "", err
	}
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(installedCopy()), "whitehat-setup.exe")); err == nil {
		if _, err := keepSetup(b, want, previousFile); err == nil {
			return want, nil
		}
	}
	_, want, err = fetchSetup(ctx, Version, sums, previousFile)
	return want, err
}

// installRelease installs one newer release, checks it, and takes it back
// when it does not work. changed says whether the installed program was
// touched at all.
func installRelease(ctx context.Context, dir, version string, n updateNote, now time.Time) (changed bool, err error) {
	if !selfcheck.Released(version) || collect.CompareDotted(version, Version) <= 0 {
		return false, fmt.Errorf("%s is not a newer release than %s", version, Version)
	}
	if n.To != version {
		n.Tries = 0
	}
	told := n.To == version && n.State == "failed"
	n = updateNote{From: Version, To: version, At: now.UTC(), Tries: n.Tries + 1, Never: n.Never}
	failed := func(err error) (bool, error) {
		n.State, n.Why = "failed", feeds.Clean(err.Error())
		if serr := saveUpdate(n); serr != nil {
			fmt.Fprintln(os.Stderr, "whitehat: could not note the update:", serr)
		}
		return false, err
	}
	sums, unsigned, err := signedSums(ctx, version)
	if err != nil {
		return failed(fmt.Errorf("the list of hashes of release %s could not be fetched: %w", version, err))
	}
	if unsigned != "" {
		if !told {
			tellAway(ctx, dir, notify.Unsigned, 1)
		}
		return failed(fmt.Errorf("release %s is not installed: %s", version, unsigned))
	}
	if sums[selfcheck.ExeName("windows", "amd64")] == "" {
		return failed(fmt.Errorf("the signed list of release %s does not name whitehat.exe", version))
	}
	if n.Previous, err = putBy(ctx); err != nil {
		return failed(fmt.Errorf("there would be no way back, so nothing was installed: %w", err))
	}
	path, want, err := fetchSetup(ctx, version, sums, "update-"+version+".exe")
	if path != "" {
		defer os.Remove(path)
	}
	if err != nil {
		return failed(err)
	}
	n.asBefore(ctx, dir, now)
	n.State = "installing"
	if err := saveUpdate(n); err != nil {
		return false, fmt.Errorf("the update could not be noted, so nothing was installed: %w", err)
	}
	if err := runSetup(ctx, path, want); err != nil {
		// Nothing was replaced when the installed program still is this one.
		if out, verr := runProgram(ctx, installedCopy(), "version"); verr == nil && strings.TrimSpace(out) == "whitehat "+Version {
			return failed(err)
		}
		return true, takeBack(ctx, dir, n, "its setup program did not finish", now)
	}
	n.State = "checking"
	if err := saveUpdate(n); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note the update:", err)
	}
	return true, finishUpdate(ctx, dir, n, sums, now)
}

// finishUpdate checks the version that was installed and ends the update: done
// or taken back. sums is its signed list, fetched here when nil.
func finishUpdate(ctx context.Context, dir string, n updateNote, sums map[string]string, now time.Time) error {
	if sums == nil {
		// Unreachable or not signed any more: the file was checked against the
		// signed list when it was installed, and the other checks remain.
		sums, _, _ = signedSums(ctx, n.To)
	}
	if problem := worksHere(ctx, dir, n, sums[selfcheck.ExeName("windows", "amd64")]); problem != "" {
		return takeBack(ctx, dir, n, problem, now)
	}
	n.State, n.Why = "done", ""
	if err := saveUpdate(n); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "whitehat: release "+n.To+" is installed, and it works here.")
	tellAway(ctx, dir, notify.Updated, 1)
	return nil
}

// takeBack puts the version before the update back.
func takeBack(ctx context.Context, dir string, n updateNote, problem string, now time.Time) error {
	if !slices.Contains(n.Never, n.To) {
		n.Never = append(n.Never, n.To)
		if len(n.Never) > 20 {
			n.Never = n.Never[len(n.Never)-20:]
		}
	}
	n.Why = feeds.Clean(problem)
	fmt.Fprintln(os.Stderr, "whitehat: release "+n.To+" does not work here ("+n.Why+"); putting "+n.From+" back.")
	err := runSetup(ctx, filepath.Join(adminDir(), previousFile), n.Previous)
	if err == nil {
		if out, verr := runProgram(ctx, installedCopy(), "version"); verr != nil || strings.TrimSpace(out) != "whitehat "+n.From {
			err = fmt.Errorf("the version before it does not start")
		}
	}
	if err != nil {
		n.State, n.Why = "stuck", n.Why+"; and "+n.From+" could not be put back: "+feeds.Clean(err.Error())
		saveUpdate(n)
		tellAway(ctx, dir, notify.Stuck, 1)
		return fmt.Errorf("release %s does not work here (%s), and %s could not be put back: %w", n.To, problem, n.From, err)
	}
	n.State = "undone"
	if err := saveUpdate(n); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note that the update was taken back:", err)
	}
	tellAway(ctx, dir, notify.Undone, 1)
	return fmt.Errorf("release %s did not work here (%s), so %s was put back", n.To, problem, n.From)
}

// worksHere checks the installed whitehat, which should be n.To, and says
// what does not work, or "". want is the hash of its program. What cannot be looked at (nobody is signed in, so the
// round's task does not start) is not held against it.
func worksHere(ctx context.Context, dir string, n updateNote, want string) string {
	exe := installedCopy()
	if exe == "" {
		return "the installed program is gone, or lies where others could replace it"
	}
	if got, err := selfcheck.Sum(exe); err != nil {
		return "the installed program cannot be read"
	} else if want != "" && got != want {
		return "the installed program is not the one its owner signed"
	}
	ask := func(limit time.Duration, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		return runProgram(ctx, exe, args...)
	}
	if out, err := ask(time.Minute, "version"); err != nil || strings.TrimSpace(out) != "whitehat "+n.To {
		return "it does not start"
	}
	if _, err := ask(5*time.Minute, "drill"); err != nil {
		return "it did not pass the drill"
	}
	if dir == "" {
		return ""
	}
	if _, err := ask(2*time.Minute, "charter", "-env", dir); err != nil {
		return "it cannot read your charter"
	}
	tasks, err := listTasks(ctx)
	if err != nil {
		return "" // the tasks cannot be listed: the next round says so
	}
	if _, ok := ownTask(tasks, health.WatchTask); ok && n.Watched {
		// It ran before, and the setup program started it again.
		if !waitFor(ctx, watchWait, func() bool {
			st, ok := watch.LoadStatus(dir)
			return ok && st.Version == n.To
		}) {
			if tasks, err := listTasks(ctx); err == nil {
				if t, ok := ownTask(tasks, health.WatchTask); ok && (strings.EqualFold(t.State, "Running") || !health.Fine(t.Result)) {
					return "the live watch does not run under it"
				}
			}
		}
	}
	if _, ok := ownTask(tasks, health.RoundTask); !ok || !n.Rounds {
		return ""
	}
	began := time.Now().UTC().Truncate(time.Second)
	if err := startTask(ctx, health.RoundTask); err != nil {
		return ""
	}
	broken := false
	waitFor(ctx, roundWait, func() bool {
		if r, ok := agent.Last(dir); ok && r.Version == n.To && !r.At.Before(began) {
			return true
		}
		if tasks, err := listTasks(ctx); err == nil {
			t, ok := ownTask(tasks, health.RoundTask)
			last, perr := time.Parse(time.RFC3339, t.Last)
			broken = ok && perr == nil && !last.Before(began) && !strings.EqualFold(t.State, "Running") && !health.Fine(t.Result)
		}
		return broken
	})
	if broken {
		return "a round of the agent ends with an error under it"
	}
	return ""
}

// asBefore notes what ran by itself here before an update, so that a version
// is not blamed for what did not work before it either.
func (n *updateNote) asBefore(ctx context.Context, dir string, now time.Time) {
	if dir == "" {
		return
	}
	if st, ok := watch.LoadStatus(dir); ok {
		n.Watched = st.Running(now)
	}
	if tasks, err := listTasks(ctx); err == nil {
		t, ok := ownTask(tasks, health.RoundTask)
		n.Rounds = ok && t.Last != "" && health.Fine(t.Result)
	}
}
func ownTask(tasks []health.Task, name string) (health.Task, bool) {
	for _, t := range tasks {
		if t.Name == name && t.Exe() != "" && !strings.EqualFold(t.State, "Disabled") {
			return t, true
		}
	}
	return health.Task{}, false
}

// waitFor asks until done says yes, at most for limit.
func waitFor(ctx context.Context, limit time.Duration, done func() bool) bool {
	end := time.Now().Add(limit)
	for {
		if done() {
			return true
		}
		if time.Now().After(end) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(updatePoll):
		}
	}
}

// updateText is how the last update went, for a person; "" when there was
// none.
func updateText(n updateNote) string {
	at := n.At.UTC().Format("2006-01-02 15:04 UTC")
	switch n.State {
	case "installing", "checking":
		return fmt.Sprintf("An update from %s to %s began at %s and has not ended yet.", n.From, n.To, at)
	case "done":
		return fmt.Sprintf("The last update, from %s to %s at %s, went well.", n.From, n.To, at)
	case "undone":
		return fmt.Sprintf("The update to %s at %s was taken back, and %s was installed again: %s. It is not tried again by itself.", n.To, at, n.From, n.Why)
	case "failed":
		return fmt.Sprintf("The update to %s at %s was not installed: %s.", n.To, at, strings.TrimSuffix(n.Why, "."))
	case "stuck":
		return fmt.Sprintf("The update to %s at %s went wrong: %s. Install whitehat again with its setup program.", n.To, at, strings.TrimSuffix(n.Why, "."))
	}
	return ""
}

// updateTrouble is what the owner should hear of the last update: one that
// was taken back or did not go through, of the last week, while this is still
// the version from before it.
func updateTrouble(n updateNote, now time.Time) string {
	if now.Sub(n.At) > 7*24*time.Hour || n.From != Version {
		return ""
	}
	if n.State == "undone" || n.State == "stuck" || n.State == "failed" && n.Tries >= updateTries {
		return updateText(n)
	}
	return ""
}

// cmdUpdate is "whitehat update".
func cmdUpdate(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (its charter says whether whitehat updates itself; the new version is also checked against it)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data, which holds the list of releases")
	apply := fs.Bool("apply", false, "install the newest release now, check that it works, and put this version back if it does not (needs administrator rights)")
	undo := fs.Bool("undo", false, "put the version from before the last update back (needs administrator rights)")
	pause := fs.Bool("pause", false, "wait for Enter before exiting (used when started from the button page)")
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
	dir, rule := "", "off"
	if *env != "" {
		if dir, err = filepath.Abs(*env); err != nil {
			return err
		}
		c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
		if err != nil {
			return err
		}
		rule = c.Rules.SelfUpdate
	}
	now := time.Now().UTC()
	n := loadUpdate()
	if *apply || *undo {
		switch {
		case *apply && *undo:
			return fmt.Errorf("-apply and -undo do not go together")
		case thisOS != "windows":
			return fmt.Errorf("whitehat updates itself on Windows only so far; releases are at %s", feeds.ReleasesPage)
		case !elevated():
			return fmt.Errorf("this needs administrator rights; run it from an elevated prompt, or press \"Update now\" on the page")
		case !isInstalled():
			return fmt.Errorf("this is not the installed whitehat, or its folder can be changed without administrator rights. Run the one in Program Files, or install the newest release with its setup program from %s", feeds.ReleasesPage)
		case !selfcheck.Released(Version):
			return fmt.Errorf("this is a build of your own (%s), which does not update itself", Version)
		case n.busy(now):
			return fmt.Errorf("an update is going on right now; see how it ended with: whitehat update")
		}
	}
	if *undo {
		if n.State != "done" || n.To != Version {
			return fmt.Errorf("there is no update to take back: this version was not installed by whitehat itself")
		}
		if err := takeBack(ctx, dir, n, "you took it back", now); loadUpdate().State != "undone" {
			return err
		}
		fmt.Println(updateText(loadUpdate()))
		return nil
	}
	fmt.Println("This is whitehat " + Version + ".")
	if *apply {
		// The list of releases is fetched with the threat data; a person who
		// asks now gets the list as it is now.
		if err := fetchReleases(ctx, feeds.NewStore(*data)); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat: the list of releases could not be fetched, so the last one is used:", err)
		}
	}
	version, _, newer := feeds.NewStore(*data).NewerRelease(Version)
	if !*apply {
		if t := updateText(n); t != "" {
			fmt.Println(t)
		}
		if !newer {
			fmt.Println("No newer release is known. The list is fetched with the threat data (whitehat feeds update).")
			return nil
		}
		fmt.Println("Release " + version + " is published.")
		if why := notYet(dir, version, rule, n, now); why == "" {
			fmt.Println("The hourly task with administrator rights installs it by itself.")
		} else {
			fmt.Println("It is not installed by itself now: " + why + ".")
			fmt.Println("To install it now, from an elevated prompt: whitehat update -apply")
		}
		return nil
	}
	if !newer {
		fmt.Println("No newer release is published. Nothing was changed.")
		return nil
	}
	fmt.Println("Installing release " + version + ". This takes a few minutes: it is checked against its owner's signature, installed, and then tried out.")
	if _, err := installRelease(ctx, dir, version, n, now); err != nil {
		return err
	}
	fmt.Println(updateText(loadUpdate()))
	return nil
}
