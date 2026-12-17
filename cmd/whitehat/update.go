package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"whitehat/internal/admindir"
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
//   - a version that fails is taken back and never tried again by itself;
//   - one whitehat at a time does this (takeTurn), and each step is noted
//     before it begins. A run that is cut short (the computer goes down, the
//     window is closed, the task is ended) is finished by the next hourly run
//     or the next "whitehat update -apply", from the step it was at.
//
// Its notes and the setup programs are in whitehat's own folder, where only
// administrators write.

const (
	updateFile = "update.json"
	turnFile   = "update.lock"
	// soak is how long another computer must have run a release before one
	// that follows installs it.
	soak = 24 * time.Hour
	// soakFresh is how old the last word of that computer may be.
	soakFresh = 72 * time.Hour
	// updateTries is how often a release whose install did not finish is tried
	// every six hours; then the owner is told, and it is tried once a day.
	updateTries = 3
	// setupLimit is how long a setup program may go on by itself after the
	// whitehat that started it has ended.
	setupLimit = 25 * time.Minute
)

// How long the checks of a new version wait; a test shortens them.
var (
	watchWait  = 5 * time.Minute
	roundWait  = 20 * time.Minute
	updatePoll = 5 * time.Second
)

// takeTurn lets one whitehat at a time change the installed program. The turn
// is given back when that whitehat ends, however it ends. A test puts its own
// here.
var takeTurn = func() (release func(), err error) {
	dir := adminDir()
	if dir == "" {
		return nil, fmt.Errorf("Windows does not say where its ProgramData folder is")
	}
	if err := adminEnsure(dir); err != nil {
		return nil, err
	}
	return admindir.Lock(filepath.Join(dir, turnFile))
}

// The states of an update. In the first three it is under way: whitehat is at
// it, or was cut short in it.
const (
	upInstalling = "installing" // the new version's setup program is run
	upChecking   = "checking"   // the new version is tried out
	upUndoing    = "undoing"    // the setup program of the version before is run
	upDone       = "done"
	upUndone     = "undone"
	upFailed     = "failed" // nothing was installed
	upStuck      = "stuck"  // the new version does not work, and is still there
)

// updateNote is the note of the last update.
type updateNote struct {
	From  string    `json:"from"`
	To    string    `json:"to"`
	At    time.Time `json:"at"`
	State string    `json:"state"`
	Since time.Time `json:"since"` // when that state began
	// Why is what did not work.
	Why   string `json:"why,omitempty"`
	Tries int    `json:"tries,omitempty"`
	// Previous is the hash of the setup program put by, that of From.
	Previous string `json:"previous_sha256,omitempty"`
	// Back is why From could not be put back.
	Back string `json:"back,omitempty"`
	// Watched: the live watch ran before the update. Rounds: so did the
	// agent's round, and its last run had not failed.
	Watched bool `json:"watched,omitempty"`
	Rounds  bool `json:"rounds,omitempty"`
	// Asked: the owner started this update. TakenBack: the owner asked for
	// the version before it. Neither is then told as whitehat's own doing.
	Asked     bool `json:"asked,omitempty"`
	TakenBack bool `json:"taken_back,omitempty"`
	// UnsignedTold: the owner's phone was told that release To is not signed.
	UnsignedTold bool `json:"unsigned_told,omitempty"`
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

// saveUpdate writes the note and waits until the disk has it.
func saveUpdate(n updateNote) error {
	dir := adminDir()
	if dir == "" {
		return fmt.Errorf("Windows does not say where its ProgramData folder is")
	}
	if err := adminEnsure(dir); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(n, "", "  ")
	return safefile.WriteThrough(filepath.Join(dir, updateFile), append(b, '\n'), 0o644)
}

// to notes that the update is now in that state.
func (n *updateNote) to(state, why string) error {
	n.State, n.Why, n.Since = state, why, time.Now().UTC()
	err := saveUpdate(*n)
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note the update:", err)
	}
	return err
}

// underWay reports whether an update has begun and not ended.
func (n updateNote) underWay() bool {
	return n.State == upInstalling || n.State == upChecking || n.State == upUndoing
}

// within reports whether the state began less than d ago.
func (n updateNote) within(d time.Duration) bool {
	ago := time.Since(n.Since)
	return ago >= 0 && ago < d
}

// busy reports whether another run of whitehat is most likely at an update
// right now, for a run that cannot take its turn to find out. The hourly task
// is ended after an hour.
func (n updateNote) busy() bool { return n.underWay() && n.within(75*time.Minute) }

// setupMayRun reports whether the setup program of an update that was cut
// short may still be running: it goes on when the window of the whitehat that
// started it is closed.
func (n updateNote) setupMayRun() bool {
	return (n.State == upInstalling || n.State == upUndoing) && n.within(setupLimit)
}

// previousSetup is the file that holds the setup program of version, the way
// back.
func previousSetup(version string) string { return "previous-" + version + ".exe" }

// doing says what is being done now: an update takes minutes.
func doing(text string) { fmt.Fprintln(os.Stderr, "whitehat: "+text+"...") }

// soaked reports whether another computer of the charter has run version for
// a day without trouble, going by its inventories.
func soaked(dir, version string, now time.Time) bool {
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil {
		return false
	}
	local := fix.LocalHost(dir, c, now)
	hist, _, _ := snapshot.LoadHistory(filepath.Join(dir, "inventory"), now)
	// An inventory that whitehat there wrote for its own folder says which
	// version is installed and whether its tasks run. One that was read over
	// SSH does not. The installed whitehat did that reading, so the version
	// that collected it is the one installed there.
	ran := func(s *snapshot.Snapshot) bool {
		for _, r := range s.Rows(health.Table) {
			if r["kind"] == "version" {
				return r["value"] == version
			}
		}
		return s.Collector.Version == version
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
		first, trouble, heard := last, false, false
		for i := len(list) - 1; i >= 0 && ran(list[i]); i-- {
			first = list[i]
			// The newest word about its tasks counts.
			if rows := first.Rows(health.Table); len(rows) > 0 && !heard {
				heard = true
				lines := health.Remote(rows, first.CollectedAt)
				trouble = len(lines) > 0 && !health.Weak(lines)
			}
		}
		if !trouble && last.CollectedAt.Sub(first.CollectedAt) >= soak {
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
	case n.To == v && n.State == upFailed && !n.At.After(now) && now.Sub(n.At) < agent.ReachRetry:
		return "the last try did not finish (" + n.Why + "); it tries again within six hours"
	case n.To == v && n.State == upFailed && !n.At.After(now) && n.Tries >= updateTries && now.Sub(n.At) < agent.Day:
		return fmt.Sprintf("%d tries did not finish (the last: %s); it now tries once a day", n.Tries, n.Why)
	case rule == "follow" && !soaked(dir, v, now):
		return "no other computer of the charter is known to have run it for a day without trouble yet"
	}
	return ""
}

// isInstalled reports whether the whitehat that is running is the installed
// copy: only that one updates itself.
func isInstalled() bool {
	exe, err := selfExe()
	want := installedCopy()
	return err == nil && want != "" && strings.EqualFold(filepath.Clean(exe), filepath.Clean(want))
}

// notHere says why this whitehat cannot update itself at all, or "".
func notHere() string {
	switch {
	case thisOS != "windows":
		return "whitehat updates itself on Windows only so far; releases are at " + feeds.ReleasesPage
	case !selfcheck.Released(Version):
		return "this is a build of your own (" + Version + "), which does not update itself"
	case !isInstalled():
		return "this is not the installed whitehat, or its folder can be changed without administrator rights. Run the one in Program Files, or install the newest release with its setup program from " + feeds.ReleasesPage
	}
	return ""
}

// ownReleases is the newest release by a list that only administrators can
// change: what runs with administrator rights neither goes by the list in the
// account's own folder nor writes there, where a planted link could lead the
// write elsewhere. The list is fetched when it is older than six hours, or
// always when atOnce is set. err says that this did not work; the last list is
// then used.
func ownReleases(ctx context.Context, now time.Time, atOnce bool) (version string, ok bool, err error) {
	dir := adminDir()
	if dir == "" {
		return "", false, fmt.Errorf("Windows does not say where its ProgramData folder is")
	}
	if err := adminEnsure(dir); err != nil {
		return "", false, err
	}
	own := filepath.Join(dir, "feeds")
	if _, err := os.Lstat(own); err == nil {
		// Someone may have made it before the folder around it was one that
		// only administrators can change.
		if why := adminProblem(own); why != "" {
			return "", false, fmt.Errorf("%s could be changed without administrator rights (%s), so whitehat does not use it. Delete it from an elevated prompt; whitehat makes it again", own, why)
		}
	}
	st := feeds.NewStore(own)
	if at := st.ReleasesAt(); atOnce || now.Sub(at) > agent.ReachRetry || at.After(now) {
		err = fetchReleases(ctx, st)
	}
	version, _, ok = st.NewerRelease(Version)
	return version, ok, err
}

// fetchReleases fetches the list of releases; a test puts its own here.
var fetchReleases = func(ctx context.Context, st *feeds.Store) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	_, err := st.Fetch(ctx, feeds.ReleaseSource(), "whitehat/"+Version)
	return err
}

// keepItself is the hourly task's part, with administrator rights: an update
// that was cut short is finished, whitehat's own files and tasks are put right
// (heals, from the charter's self_repair), and a newer release is installed
// (rule, the charter's self_update). It returns true when it changed which
// whitehat is installed: the program that called it should then end.
func keepItself(ctx context.Context, dir, rule string, heals bool, now time.Time) bool {
	release, err := takeTurn()
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: its own files and updates are left for the next run:", feeds.Clean(err.Error()))
		return false
	}
	defer release()
	able := elevated() && notHere() == ""
	if able {
		if changed, wait := resumeUpdate(ctx, dir, now); changed || wait {
			return changed
		}
	}
	if heals {
		selfHeal(ctx, dir, now)
		retaskAdmin(ctx, dir, now)
	}
	if !able || rule == "off" {
		return false
	}
	version, ok, err := ownReleases(ctx, now, false)
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: the list of its releases could not be fetched:", feeds.Clean(err.Error()))
	}
	if !ok {
		return false
	}
	n := loadUpdate()
	if why := notYet(dir, version, rule, n, now); why != "" {
		fmt.Fprintln(os.Stderr, "whitehat: release "+version+" is published, and is not installed by itself now: "+why+".")
		return false
	}
	fmt.Fprintln(os.Stderr, "whitehat: installing its release "+version+" by itself, because the charter says self_update: "+rule)
	changed, err := installRelease(ctx, dir, version, n, false, now)
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: the update did not go through:", err)
	}
	return changed
}

// resumeUpdate goes on with an update that was cut short, and tries again to
// take back a version that does not work and could not be taken back. The
// caller has the turn, so no other whitehat is at it. changed: the installed
// program was touched. wait: not now, and nothing else should be done to
// whitehat's own files before.
func resumeUpdate(ctx context.Context, dir string, now time.Time) (changed, wait bool) {
	n := loadUpdate()
	say := func(err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, "whitehat:", err)
		}
	}
	switch {
	case n.State == upStuck && n.From == Version:
		// It is back after all: its owner installed it, or it starts now.
		n.Back = ""
		n.to(upUndone, n.Why)
	case n.State == upStuck && n.To == Version && !n.within(agent.ReachRetry):
		say(takeBack(ctx, dir, n, n.Why))
		return true, false
	case !n.underWay():
	case n.setupMayRun():
		fmt.Fprintln(os.Stderr, "whitehat: the setup program of an update that was cut short may still be running; going on with it later.")
		return false, true
	case n.State == upUndoing && (n.To == Version || n.From == Version):
		fmt.Fprintln(os.Stderr, "whitehat: taking the update to "+n.To+" back was cut short; going on with it.")
		say(takeBack(ctx, dir, n, n.Why))
		return true, false
	case n.To == Version:
		fmt.Fprintln(os.Stderr, "whitehat: the update to "+Version+" was cut short; going on with it.")
		if n.State == upInstalling {
			// The program is the new one, but its setup program may not have
			// come to its end: it is run once more.
			path, want, _, err := fetchRelease(ctx, Version)
			if path != "" {
				defer os.Remove(path)
			}
			switch {
			case err == nil:
				n.to(upInstalling, "")
				if err := runSetup(context.WithoutCancel(ctx), path, want); err != nil {
					say(takeBack(ctx, dir, n, "its setup program did not finish"))
					return true, false
				}
			case now.Sub(n.At) < agent.Day:
				fmt.Fprintln(os.Stderr, "whitehat: its setup program could not be fetched again, so this waits:", err)
				return false, true
			}
		}
		say(finishUpdate(ctx, dir, n, ""))
		return true, false
	default:
		n.to(upFailed, "it was cut short before anything was installed")
	}
	return false, false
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
		if _, err := keepSetup(b, want, previousSetup(Version)); err == nil {
			return want, nil
		}
	}
	_, want, err = fetchSetup(ctx, Version, sums, previousSetup(Version))
	return want, err
}

// onlyPrevious removes the ways back of earlier updates, once the note names
// the one to version.
func onlyPrevious(version string) {
	old, _ := filepath.Glob(filepath.Join(adminDir(), previousSetup("*")))
	for _, p := range old {
		if filepath.Base(p) != previousSetup(version) {
			os.Remove(p)
		}
	}
}

// notSigned is the error of a release whose list its owner did not sign.
type notSigned struct{ error }

// fetchRelease fetches the setup program of a release its owner signed. want
// is its hash and program that of the whitehat.exe it installs, both from the
// signed list.
func fetchRelease(ctx context.Context, version string) (path, want, program string, err error) {
	sums, unsigned, err := signedSums(ctx, version)
	if err != nil {
		return "", "", "", fmt.Errorf("the list of hashes of release %s could not be fetched: %w", version, err)
	}
	if unsigned != "" {
		return "", "", "", notSigned{fmt.Errorf("release %s is not installed: %s", version, unsigned)}
	}
	if program = sums[selfcheck.ExeName("windows", "amd64")]; program == "" {
		return "", "", "", fmt.Errorf("the signed list of release %s does not name whitehat.exe", version)
	}
	path, want, err = fetchSetup(ctx, version, sums, "update-"+version+".exe")
	return path, want, program, err
}

// installRelease installs one newer release, checks it, and takes it back
// when it does not work. asked: a person started it. changed says whether the
// installed program was touched at all. The caller has the turn.
func installRelease(ctx context.Context, dir, version string, last updateNote, asked bool, now time.Time) (changed bool, err error) {
	if !selfcheck.Released(version) || collect.CompareDotted(version, Version) <= 0 {
		return false, fmt.Errorf("%s is not a newer release than %s", version, Version)
	}
	n := updateNote{From: Version, To: version, At: now.UTC(), Tries: 1, Asked: asked, Never: last.Never}
	if last.To == version {
		n.Tries, n.UnsignedTold = last.Tries+1, last.UnsignedTold
	}
	fail := func(err error) (bool, error) {
		n.to(upFailed, feeds.Clean(err.Error()))
		return false, err
	}
	doing("fetching release " + version + " and checking its owner's signature")
	path, want, program, err := fetchRelease(ctx, version)
	if path != "" {
		defer os.Remove(path)
	}
	if err != nil {
		if u := (notSigned{}); errors.As(err, &u) && !n.UnsignedTold {
			n.UnsignedTold = true
			tellAway(ctx, dir, notify.Unsigned, 1)
		}
		return fail(err)
	}
	doing("putting the setup program of " + Version + " by, as the way back")
	if n.Previous, err = putBy(ctx); err != nil {
		return fail(fmt.Errorf("there would be no way back, so nothing was installed: %w", err))
	}
	n.asBefore(ctx, dir, now)
	if ctx.Err() != nil {
		return fail(errors.New("it was stopped before anything was installed"))
	}
	if err := n.to(upInstalling, ""); err != nil {
		return false, fmt.Errorf("the update could not be noted, so nothing was installed: %w", err)
	}
	onlyPrevious(Version)
	// From here on the installed program changes: the setup program comes to
	// its end even when the person stops this run.
	doing("installing it")
	if err := runSetup(context.WithoutCancel(ctx), path, want); err != nil {
		// Nothing was replaced when the installed program still is this one.
		if installedVersion(ctx) == Version {
			return fail(err)
		}
		return true, takeBack(ctx, dir, n, "its setup program did not finish")
	}
	return true, finishUpdate(ctx, dir, n, program)
}

// installedVersion is the version the installed program says it is, or "".
func installedVersion(ctx context.Context) string {
	exe := installedCopy()
	if exe == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	out, err := runProgram(ctx, exe, "version")
	if err != nil {
		return ""
	}
	v, _ := strings.CutPrefix(strings.TrimSpace(out), "whitehat ")
	return v
}

// finishUpdate checks the version that was installed and ends the update: done
// or taken back. program is the hash of its whitehat.exe; when "" it is
// fetched here. A check that is itself cut short says nothing about the
// version: the note stays as it is, and the next run checks it.
func finishUpdate(ctx context.Context, dir string, n updateNote, program string) error {
	n.to(upChecking, "")
	if program == "" {
		// Unreachable or not signed any more: the setup program was checked
		// against the signed list before it ran, and the other checks remain.
		sums, _, _ := signedSums(ctx, n.To)
		program = sums[selfcheck.ExeName("windows", "amd64")]
	}
	problem := worksHere(ctx, dir, n, program)
	if ctx.Err() != nil {
		return fmt.Errorf("release %s is installed, but trying it out was stopped. The next hourly run does that again; or run: whitehat update -apply", n.To)
	}
	if problem != "" {
		return takeBack(ctx, dir, n, problem)
	}
	n.Never = slices.DeleteFunc(n.Never, func(v string) bool { return v == n.To })
	if err := n.to(upDone, ""); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "whitehat: release "+n.To+" is installed, and it works here.")
	if !n.Asked {
		tellAway(ctx, dir, notify.Updated, 1)
	}
	return nil
}

// takeBack puts the version before the update back. That it has to be is noted
// first: a run that is cut short here must not forget it. It always returns an
// error, which says how that went.
func takeBack(ctx context.Context, dir string, n updateNote, problem string) error {
	ctx = context.WithoutCancel(ctx) // it is not stopped halfway
	if !slices.Contains(n.Never, n.To) {
		n.Never = append(n.Never, n.To)
		if len(n.Never) > 20 {
			n.Never = n.Never[len(n.Never)-20:]
		}
	}
	told := n.Back != ""
	n.to(upUndoing, feeds.Clean(problem))
	doing("putting " + n.From + " back in place of " + n.To + " (" + n.Why + ")")
	err := runSetup(ctx, filepath.Join(adminDir(), previousSetup(n.From)), n.Previous)
	if installedVersion(ctx) != n.From {
		if err == nil {
			err = errors.New("the version before it does not start")
		}
		n.Back = feeds.Clean(err.Error())
		n.to(upStuck, n.Why)
		if !told {
			tellAway(ctx, dir, notify.Stuck, 1)
		}
		return fmt.Errorf("release %s does not work here (%s), and %s could not be put back: %w", n.To, n.Why, n.From, err)
	}
	n.Back = ""
	n.to(upUndone, n.Why)
	if !n.TakenBack {
		tellAway(ctx, dir, notify.Undone, 1)
	}
	return fmt.Errorf("release %s did not work here (%s), so %s was put back", n.To, n.Why, n.From)
}

// worksHere checks the installed whitehat, which should be n.To, and says
// what does not work, or "". want is the hash of its program. What cannot be
// looked at (nobody is signed in, so the round's task does not start) is not
// held against it.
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
	doing("trying " + n.To + " out: that it starts, passes the drill and reads your charter")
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
		doing("waiting for the live watch under " + n.To + " (some minutes at most)")
		if !watchRuns(ctx, dir, n.To) {
			return "the live watch does not run under it"
		}
	}
	if _, ok := ownTask(tasks, health.RoundTask); !ok || !n.Rounds {
		return ""
	}
	doing("waiting for a round of the agent under " + n.To + " (20 minutes at most)")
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
			broken = ok && ranSince(t, began) && !strings.EqualFold(t.State, "Running") && !health.Fine(t.Result)
		}
		return broken
	})
	if broken {
		return "a round of the agent ends with an error under it"
	}
	return ""
}

// ranSince reports whether the task was started at began or later.
func ranSince(t health.Task, began time.Time) bool {
	last, err := time.Parse(time.RFC3339, t.Last)
	return err == nil && !last.Before(began)
}

// watchRuns reports whether the live watch, which ran before the update, runs
// under version. The setup program started it again.
func watchRuns(ctx context.Context, dir, version string) bool {
	seen := func() bool {
		st, ok := watch.LoadStatus(dir)
		return ok && st.Version == version
	}
	if waitFor(ctx, watchWait, seen) {
		return true
	}
	// No word of it. One that crashes at once leaves no trace in its task
	// either: Windows' console host, which starts it, always ends with code 0.
	// So it is started once more, to tell that from a task that cannot start
	// because nobody is signed in.
	began := time.Now().UTC().Truncate(time.Second)
	if startTask(ctx, health.WatchTask) != nil || waitFor(ctx, watchWait, seen) {
		return true
	}
	tasks, err := listTasks(ctx)
	if err != nil {
		return true
	}
	t, ok := ownTask(tasks, health.WatchTask)
	return !ok || !strings.EqualFold(t.State, "Running") && !ranSince(t, began)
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
	at, why := n.At.UTC().Format("2006-01-02 15:04 UTC"), strings.TrimSuffix(n.Why, ".")
	switch n.State {
	case upInstalling, upChecking, upUndoing:
		return fmt.Sprintf("An update from %s to %s began at %s and has not ended yet.", n.From, n.To, at)
	case upDone:
		return fmt.Sprintf("The last update, from %s to %s at %s, went well.", n.From, n.To, at)
	case upUndone:
		return fmt.Sprintf("The update to %s at %s was taken back, and %s was installed again: %s. It is not tried again by itself.", n.To, at, n.From, why)
	case upFailed:
		return fmt.Sprintf("The update to %s at %s was not installed: %s.", n.To, at, why)
	case upStuck:
		return fmt.Sprintf("The update to %s at %s went wrong: %s; and %s could not be put back: %s. Install whitehat again with its setup program.", n.To, at, why, n.From, strings.TrimSuffix(n.Back, "."))
	}
	return ""
}

// updateTrouble is what the owner should hear of the last update: a version
// that does not work and is still installed; an update that began and that
// nothing finishes; and, of the last week and while this is still the version
// from before it, one that was taken back or did not go through. An update the
// owner took back is no trouble.
func updateTrouble(n updateNote, now time.Time) string {
	here := n.From == Version || n.To == Version
	switch {
	case n.State == upStuck && here:
		return updateText(n)
	case n.underWay() && here && !n.busy() && now.Sub(n.At) > agent.Day:
		return updateText(n) + " To finish it, from an elevated PowerShell: whitehat update -apply"
	case now.Sub(n.At) > 7*agent.Day || n.From != Version:
	case n.State == upUndone && !n.TakenBack, n.State == upFailed && n.Tries >= updateTries:
		return updateText(n)
	}
	return ""
}

// cmdUpdate is "whitehat update".
func cmdUpdate(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (its charter says whether whitehat updates itself; the new version is also checked against it)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data, whose list of releases is read when neither -apply nor -undo is given")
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
	if !*apply && !*undo {
		updateStatus(dir, rule, *data, now)
		return nil
	}
	if *apply && *undo {
		return fmt.Errorf("-apply and -undo do not go together")
	}
	if why := notHere(); why != "" {
		return errors.New(why)
	}
	if !elevated() {
		return fmt.Errorf("this needs administrator rights; run it from an elevated prompt, or press \"Update now\" on the page")
	}
	release, err := takeTurn()
	if errors.Is(err, admindir.ErrHeld) {
		return fmt.Errorf("another whitehat is updating or repairing itself right now; see how it ended with: whitehat update")
	}
	if err != nil {
		return err
	}
	defer release()
	n := loadUpdate()
	if n.setupMayRun() {
		return fmt.Errorf("the setup program of an update that was cut short may still be running; try again in half an hour")
	}
	if *undo {
		return undoUpdate(ctx, dir, n)
	}
	return applyUpdate(ctx, dir, n, now)
}

// updateStatus is "whitehat update" without a switch: it only says.
func updateStatus(dir, rule, data string, now time.Time) {
	n := loadUpdate()
	fmt.Println("This is whitehat " + Version + ".")
	if t := updateText(n); t != "" {
		fmt.Println(t)
	}
	version, page, newer := feeds.NewStore(data).NewerRelease(Version)
	if !newer {
		fmt.Println("No newer release is known. The list is fetched with the threat data (whitehat feeds update).")
		return
	}
	fmt.Println("Release " + version + " is published.")
	if why := notHere(); why != "" {
		fmt.Println("It is not installed by itself: " + why + ".")
		fmt.Println("That release: " + page)
		return
	}
	if why := notYet(dir, version, rule, n, now); why != "" {
		fmt.Println("It is not installed by itself now: " + why + ".")
		fmt.Println("To install it now, from an elevated prompt: whitehat update -apply")
		return
	}
	fmt.Println("The hourly task with administrator rights installs it by itself, where you registered that task (scripts\\Schedule-Reports.ps1 -AutoRemediate).")
}

// undoUpdate is "whitehat update -undo".
func undoUpdate(ctx context.Context, dir string, n updateNote) error {
	if n.To != Version || n.From == "" || n.Previous == "" || n.State != upDone && n.State != upStuck && !n.underWay() {
		return fmt.Errorf("there is no update to take back: whitehat has no note of putting %s here itself", Version)
	}
	n.TakenBack = true
	err := takeBack(ctx, dir, n, "you took it back")
	if n = loadUpdate(); n.State != upUndone {
		return err
	}
	fmt.Println(updateText(n))
	return nil
}

// applyUpdate is "whitehat update -apply".
func applyUpdate(ctx context.Context, dir string, n updateNote, now time.Time) error {
	fmt.Println("This is whitehat " + Version + ". Keep this window open until it says how it went.")
	if n.underWay() {
		changed, wait := resumeUpdate(ctx, dir, now)
		if wait {
			return fmt.Errorf("the update to %s that was cut short could not be finished now; try again later", n.To)
		}
		n = loadUpdate()
		if changed && n.State != upDone {
			return errors.New(updateText(n))
		}
		if changed {
			fmt.Println(updateText(n))
			return nil
		}
	}
	version, newer, err := ownReleases(ctx, now, true)
	if err != nil && !newer {
		return fmt.Errorf("the list of releases could not be fetched, and nothing was changed: %s", feeds.Clean(err.Error()))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: the list of releases could not be fetched, so the last one is used:", feeds.Clean(err.Error()))
	}
	if !newer {
		fmt.Println("No newer release is published. Nothing was changed.")
		return nil
	}
	fmt.Println("Installing release " + version + ". This takes some minutes: it is checked against its owner's signature, installed, and then tried out.")
	if _, err := installRelease(ctx, dir, version, n, true, now); err != nil {
		return err
	}
	fmt.Println(updateText(loadUpdate()))
	return nil
}
