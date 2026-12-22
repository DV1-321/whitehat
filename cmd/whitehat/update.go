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
	"reflect"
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
	"whitehat/internal/wording"
)

// whitehat installs its own newer releases, and takes one back that does not
// work. The hourly task with administrator rights does it where the charter
// says self_update: alone (as soon as a release is seen) or follow (only after
// another computer of the charter has run that release for two hours without
// trouble; the round reads that computer about once an hour meanwhile, so it
// follows within hours); a person does it with "whitehat update -apply" or the
// page.
//
// What it keeps to:
//   - only a release whose list of hashes the owner signed for that version
//     (internal/relsign) is installed, and only a newer one;
//   - before anything is changed, the setup program of the version that runs
//     now is put by, so there is always something to go back to. Without it
//     there is no update;
//   - the whitehat that ran the update, which is the old one, checks the new
//     one: its file, that it starts, passes the drill and reads the charter,
//     and that the live watch and a round of the agent run under it. Only when
//     that run was cut short does the new version check itself;
//   - a version that fails is taken back and never tried again by itself;
//   - what installed nothing changes nothing, the way back of the last update
//     included;
//   - one whitehat at a time does this (takeTurn), and each step is noted
//     before it begins. A run that is cut short (the computer goes down, the
//     window is closed, the task is ended) is finished by the next hourly run
//     or the next "whitehat update -apply", from the step it was at.
//
// On Linux and macOS there is no setup program: the program itself is fetched,
// put by and put in place (carrier.go). What is said here of a setup program
// holds for it too.
//
// Its note and the setup programs are in a folder that nobody but an
// administrator may even read: whoever may read a file can also keep whitehat
// from it. A copy of the note, which nothing with administrator rights goes
// by, lies beside that folder for the page, the round and "whitehat update".

const (
	updateFolder = "update"      // the folder for administrators only
	noteFile     = "note.json"   // in it: the note of the last update
	turnFile     = "lock"        // in it: who has the turn
	updateFile   = "update.json" // the copy of the note
	// soak is how long another computer must have run a release before one
	// that follows installs it: long enough that its try-out of the release
	// (half an hour at most) has ended, and its hourly round ran under it.
	soak = 2 * time.Hour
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
	dir, err := updateDir()
	if err != nil {
		return nil, err
	}
	p := filepath.Join(dir, turnFile)
	if err := ownFileOnly(p); err != nil {
		return nil, err
	}
	return admindir.Lock(p)
}

// updateDir makes the folder for administrators only, and names it.
func updateDir() (string, error) {
	dir := adminDir()
	if dir == "" {
		return "", fmt.Errorf("Windows does not say where its ProgramData folder is")
	}
	if err := adminEnsure(dir); err != nil {
		return "", err
	}
	own := filepath.Join(dir, updateFolder)
	return own, adminPrivate(own)
}

// ownFileOnly refuses a file in that folder that someone without administrator
// rights owns or may change: one that was put there before the folder was
// whitehat's own. No file is fine.
func ownFileOnly(path string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if why := adminProblem(path); why != "" {
		return fmt.Errorf("%s could be changed without administrator rights (%s), so whitehat does not use it. Delete it with administrator rights; whitehat makes it again", path, why)
	}
	return nil
}

// The states of an update. In the first three it is under way: whitehat is at
// it, or was cut short in it.
const (
	upInstalling = "installing" // the new version's setup program is run
	upChecking   = "checking"   // the new version is tried out
	upUndoing    = "undoing"    // the setup program of the version before is run
	upDone       = "done"
	upUndone     = "undone"
	upStuck      = "stuck" // the new version does not work, and is still there
)

// updateNote is the note of the last update that put another version there.
type updateNote struct {
	From  string    `json:"from"`
	To    string    `json:"to"`
	At    time.Time `json:"at"`
	State string    `json:"state"`
	Since time.Time `json:"since"` // when that state began
	// Why is what did not work.
	Why string `json:"why,omitempty"`
	// Previous is the hash of the setup program put by, that of From.
	Previous string `json:"previous_sha256,omitempty"`
	// Back is why From could not be put back.
	Back string `json:"back,omitempty"`
	// Watched: the live watch ran before the update. Rounds: so did the
	// agent's round, and its last run had not failed. Charter: the charter
	// could be read, and its seal was whole.
	Watched bool `json:"watched,omitempty"`
	Rounds  bool `json:"rounds,omitempty"`
	Charter bool `json:"charter,omitempty"`
	// Asked: the owner started this update. TakenBack: the owner asked for
	// the version before it. Neither is then told as whitehat's own doing.
	Asked     bool `json:"asked,omitempty"`
	TakenBack bool `json:"taken_back,omitempty"`
	// Never are the versions that were taken back.
	Never []string `json:"never,omitempty"`
	// Try is the last try that installed nothing.
	Try failedTry `json:"try"`
	// Before is the update that put From there, while this one has not ended
	// well: if nothing comes of this one, that one still has its way back.
	Before *updateNote `json:"before,omitempty"`
	// NoList is since when the list of releases could not be fetched, and
	// NoListWhy why not.
	NoList    time.Time `json:"no_list"`
	NoListWhy string    `json:"no_list_why,omitempty"`
	// Follows is the newer release this computer waits for another one to run
	// first (self_update: follow), and FollowsSince since when it waits.
	Follows      string    `json:"follows,omitempty"`
	FollowsSince time.Time `json:"follows_since,omitzero"`
	// Unusable, in the copy only, says that the note itself cannot be used.
	Unusable string `json:"unusable,omitempty"`
}

// failedTry is a try at a release that installed nothing.
type failedTry struct {
	To    string    `json:"to,omitempty"`
	At    time.Time `json:"at"`
	Why   string    `json:"why,omitempty"`
	Tries int       `json:"tries,omitempty"`
	// UnsignedTold: the owner's phone was told that the release is not signed.
	UnsignedTold bool `json:"unsigned_told,omitempty"`
}

// noteMost bounds the note, and what is read of it.
const noteMost = 1 << 16

// parseNote reads a note. A version in it becomes part of a file name.
func parseNote(b []byte) (n updateNote, err error) {
	if err := json.Unmarshal(b, &n); err != nil {
		return updateNote{}, err
	}
	for m := &n; m != nil; m = m.Before {
		for _, v := range []string{m.From, m.To, m.Try.To} {
			if v != "" && !selfcheck.Released(v) {
				return updateNote{}, errors.New("it names a version that is none")
			}
		}
		m.Never = slices.DeleteFunc(m.Never, func(v string) bool { return !selfcheck.Released(v) })
	}
	return n, nil
}

func readNote(path string) (updateNote, error) {
	if st, err := os.Lstat(path); err != nil {
		return updateNote{}, err
	} else if st.Size() > noteMost {
		return updateNote{}, errors.New("it is too large")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return updateNote{}, err
	}
	return parseNote(b)
}

// loadNote reads the note that whitehat goes by; it needs administrator rights.
// A note that is there and cannot be used is an error and never "no update
// yet": whitehat would forget the way back and what it took back.
func loadNote() (updateNote, error) {
	dir, err := updateDir()
	if err != nil {
		return updateNote{}, err
	}
	p := filepath.Join(dir, noteFile)
	if err := ownFileOnly(p); err != nil {
		return updateNote{}, err
	}
	n, err := readNote(p)
	if errors.Is(err, os.ErrNotExist) {
		return updateNote{}, nil
	}
	if err != nil {
		return updateNote{}, fmt.Errorf("the note of its last update, %s, cannot be used (%v). If this stays so, delete it with administrator rights; whitehat then updates itself again, without a way back to the version before", p, err)
	}
	return n, nil
}

// loadUpdate reads the copy of the note, to say how things are.
func loadUpdate() updateNote {
	dir := adminDir()
	if dir == "" {
		return updateNote{}
	}
	p := filepath.Join(dir, updateFile)
	if _, err := os.Lstat(p); err != nil || adminProblem(p) != "" {
		return updateNote{}
	}
	n, err := readNote(p)
	if err != nil {
		return updateNote{Unusable: fmt.Sprintf("how the last update went cannot be read: %v", err)}
	}
	return n
}

// saveUpdate writes the note and waits until the disk has it, then the copy.
func saveUpdate(n updateNote) error {
	dir, err := updateDir()
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(n, "", "  ")
	if err := safefile.WriteThrough(filepath.Join(dir, noteFile), append(b, '\n'), 0o600); err != nil {
		return err
	}
	saveCopy(n)
	return nil
}

// saveCopy writes the copy. A program that has it open can be in the way; the
// next note is then copied again.
func saveCopy(n updateNote) {
	b, _ := json.MarshalIndent(n, "", "  ")
	if err := safefile.Write(filepath.Join(adminDir(), updateFile), append(b, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: how the update went could not be written down for the page:", err)
	}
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

// standing is the update that put the version there that runs now: this one, or
// the one before it when this one did not stay.
func (n updateNote) standing() (updateNote, bool) {
	if n.To == Version && n.State != "" {
		return n, true
	}
	if n.Before != nil && n.Before.To == Version {
		b := *n.Before
		b.Never, b.Try, b.NoList, b.NoListWhy = n.Never, n.Try, n.NoList, n.NoListWhy
		return b, true
	}
	return updateNote{Never: n.Never, Try: n.Try, NoList: n.NoList, NoListWhy: n.NoListWhy}, false
}

// installedNothing ends a try at a release that installed nothing: last, the
// note of the update before it, stays, with the try beside it.
func installedNothing(last updateNote, to string, at time.Time, why string, unsignedTold bool) {
	try := failedTry{To: to, At: at.UTC(), Why: feeds.Clean(why), Tries: 1, UnsignedTold: unsignedTold}
	if last.Try.To == to {
		try.Tries += last.Try.Tries
		try.UnsignedTold = try.UnsignedTold || last.Try.UnsignedTold
	}
	last.Try = try
	if err := saveUpdate(last); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note the update:", err)
	}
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
// started it is closed. Where whitehat itself puts the program in place,
// nothing goes on after it.
func (n updateNote) setupMayRun() bool {
	return bySetup() && (n.State == upInstalling || n.State == upUndoing) && n.within(setupLimit)
}

// previousSetup is the file that holds the setup program of version, the way
// back.
func previousSetup(version string) string { return kept("previous", version) }

// doing says what is being done now: an update takes minutes.
func doing(text string) { fmt.Fprintln(os.Stderr, "whitehat: "+text+"...") }

// soaked reports whether another computer of the charter has run version for
// two hours (soak) without trouble, going by its inventories.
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
		if h.Name == local || !h.RunsWhitehat() || len(list) == 0 {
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

// nobodyFirst is said where self_update says follow and there is nobody to
// follow: whitehat would wait for good, and without this nothing would say so.
const nobodyFirst = "your charter says self_update: follow, which waits until another computer has run a release for two hours, and it names no other computer that could. For one computer, say: whitehat update -auto yes"

// followsNobody reports whether whitehat here waits for a computer that the
// charter in dir does not name.
func followsNobody(dir string, now time.Time) bool {
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	return err == nil && c.FollowsNobody(fix.LocalHost(dir, c, now))
}

// followTrouble says that, as a sentence of its own, or "".
func followTrouble(dir string, now time.Time) string {
	if !followsNobody(dir, now) {
		return ""
	}
	return "whitehat will not update itself here: " + nobodyFirst + "."
}

// autoAnswers is what "whitehat update -auto" takes, and what each writes into
// the charter's row self_update.
var autoAnswers = map[string]string{"yes": "alone", "no": "off", "follow": "follow"}

// setAuto is "whitehat update -auto": the owner says whether whitehat keeps
// itself up to date. It writes the one row self_update of the charter
// (charter.SetSelfUpdate) and nothing else. On a sealed charter it asks for
// the seal's passphrase at the keyboard and seals the changed charter with it.
func setAuto(ctx context.Context, dir, answer string, now time.Time) error {
	value, ok := autoAnswers[strings.ToLower(strings.TrimSpace(answer))]
	if !ok {
		return fmt.Errorf("-auto takes yes, no or follow, not %q", answer)
	}
	if dir == "" {
		return errors.New("-auto needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	path := filepath.Join(dir, "CHARTER.md")
	c, err := charter.Load(path)
	if err != nil {
		return err
	}
	if c.Seal.Tripped() {
		return fmt.Errorf("the seal on the charter is broken (%s), so nothing was changed. If the change to the charter was yours, seal it again first: whitehat seal -env %s", c.Seal.Why(), wording.Arg(dir))
	}
	fmt.Println("Your charter: " + path)
	// A no is written down even where it changes nothing, so the setup
	// program does not ask again as if nobody had answered.
	if c.Rules.SelfUpdate != value || c.Rules.Raw["self_update"] == "" {
		pass := ""
		if c.Seal.Intact() {
			if pass, err = askPass("The charter is sealed. Passphrase of the seal: "); err != nil {
				if c.Rules.SelfUpdate != value {
					return err
				}
				// Only the row would be new, not what the charter means: where
				// nobody can type the passphrase (the setup program run over
				// SSH), that is no failure.
				fmt.Println("Your charter already means that. It is sealed and the passphrase could not be read here (" + err.Error() + "), so the row was not written; nothing changes.")
				return nil
			}
		}
		if err := charter.SetSelfUpdate(path, value, "the command whitehat update", pass, now); err != nil {
			return err
		}
		if c, err = charter.Load(path); err != nil {
			return err
		}
		agent.AcceptRule(dir, "self_update", c)
		if c.Seal.Sealed {
			fmt.Println("The charter is changed and sealed again with your passphrase.")
		}
	}
	switch value {
	case "off":
		fmt.Println("whitehat does not update itself. The overview says when a newer release is published, and \"Update now\" there installs it.")
		return nil
	case "follow":
		fmt.Println("whitehat updates itself once another computer of your charter has run a release for two hours without trouble.")
	default:
		fmt.Println("whitehat keeps itself up to date: it installs only a release its owner signed, tries it out, and goes back if it does not work here.")
	}
	if t := followTrouble(dir, now); t != "" {
		fmt.Println(t)
	}
	if why := notHere(); why != "" {
		fmt.Println("For now it cannot: " + why + ".")
	} else if tasks, err := listTasks(ctx); err == nil {
		if _, ok := ownTask(tasks, health.AloneTask); !ok {
			fmt.Println("It does that once an hour, where whitehat starts with the computer, and here it does not yet. To switch that on: whitehat tasks -register")
		}
	}
	return nil
}

// askPass reads the seal's passphrase at the keyboard; a test answers here.
var askPass = readPassphrase

// notYet says why the newer release v should not be installed by itself now,
// or "" when it should.
func notYet(dir, v, rule string, n updateNote, now time.Time) string {
	switch {
	case rule != "alone" && rule != "follow":
		return "the charter does not let whitehat update itself (self_update)"
	case n.TakenBack && n.To == v:
		return "you took it back after it was installed, so it is not installed by itself again"
	case slices.Contains(n.Never, v):
		return "it was installed before, did not work here and was taken back"
	case n.Try.To == v && !n.Try.At.After(now) && now.Sub(n.Try.At) < agent.ReachRetry:
		return "the last try did not finish (" + n.Try.Why + "); it tries again within six hours"
	case n.Try.To == v && !n.Try.At.After(now) && n.Try.Tries >= updateTries && now.Sub(n.Try.At) < agent.Day:
		return fmt.Sprintf("%d tries did not finish (the last: %s); it now tries once a day", n.Try.Tries, n.Try.Why)
	case rule == "follow" && followsNobody(dir, now):
		return nobodyFirst
	case rule == "follow" && !soaked(dir, v, now):
		return notSoaked
	}
	return ""
}

// notSoaked is why a computer that follows waits for a release.
const notSoaked = "no other computer of the charter is known to have run it for two hours without trouble yet"

// waitsFor notes which release this computer waits for another one to run
// first ("" for none), and since when. The round reads the other computers
// about once an hour while it waits (agent.ReadDue), so that this one follows
// within hours, not days.
func (n *updateNote) waitsFor(version string, now time.Time) {
	if n.Follows == version {
		return
	}
	n.Follows, n.FollowsSince = version, time.Time{}
	if version != "" {
		n.FollowsSince = now.UTC()
	}
	if err := saveUpdate(*n); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not note that:", err)
	}
}

// leads marks the hosts of the round that may run a newer release first while
// whitehat here waits to follow them (u, the copy of the note): the round reads
// them about once an hour then. One that has not run that release yet is read
// so for a day; after that, once a day as before. One whose newest inventory
// shows it is read until whitehat here follows.
func leads(st *agent.State, c *charter.Charter, u updateNote, now time.Time) {
	if c == nil || c.Rules.SelfUpdate != "follow" || u.Follows == "" {
		return
	}
	runs := map[string]bool{}
	for _, h := range c.Hosts {
		runs[h.Name] = h.RunsWhitehat()
	}
	fresh := !u.FollowsSince.After(now) && now.Sub(u.FollowsSince) < agent.Day
	for i, h := range st.Hosts {
		st.Hosts[i].Lead = !h.Local && runs[h.Name] && (fresh || h.ReadBy == u.Follows)
	}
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
	case thisOS != "windows" && thisOS != "linux" && thisOS != "darwin":
		return "whitehat updates itself on Windows, Linux and macOS only; releases are at " + feeds.ReleasesPage
	case !selfcheck.Released(Version):
		return "this is a build of your own (" + Version + "), which does not update itself"
	case !isInstalled() && !bySetup():
		return "this is not the installed whitehat, or its folder can be changed by others than root. Run " + installPath() + ", or install a release you downloaded from " + feeds.ReleasesPage + " with: sudo ./whitehat install"
	case !isInstalled():
		return "this is not the installed whitehat, or its folder can be changed without administrator rights. Run the one in Program Files, or install the newest release with its setup program from " + feeds.ReleasesPage
	}
	return ""
}

// ownReleases is the newest release by a list that only administrators can
// change: what runs with administrator rights neither goes by the list in the
// account's own folder nor writes there, where a planted link could lead the
// write elsewhere. The list is fetched when it is older than releasesEvery, or
// always when atOnce is set. err says that this did not work; the last list is
// then used.
func ownReleases(ctx context.Context, now time.Time, atOnce bool) (version string, ok bool, err error) {
	dir, err := updateDir()
	if err != nil {
		return "", false, err
	}
	own := filepath.Join(dir, "feeds")
	// Someone may have made it before the folder around it was one that only
	// administrators can change.
	if err := ownFileOnly(own); err != nil {
		return "", false, err
	}
	st := feeds.NewStore(own)
	if at := st.ReleasesAt(); atOnce || now.Sub(at) > releasesEvery || at.After(now) {
		err = fetchReleases(ctx, st)
	}
	version, _, ok = st.NewerRelease(Version)
	return version, ok, err
}

// releasesEvery is how old the list of releases may grow before the hourly
// task fetches it again. It was six hours, so a computer that updates alone
// took up to seven hours to see a new release. It is a little under an hour, so
// that each run of the hourly task asks once: the run before fetched it some
// seconds after the hour. That is one question an hour for each computer;
// GitHub answers 60 an hour for one address, and when it refuses, the list of
// hashes of the newest release is asked for instead (feeds.ReleaseSource).
const releasesEvery = 50 * time.Minute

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
	able := elevated() && notHere() == ""
	release, err := takeTurn()
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: its own files and updates are left for the next run:", feeds.Clean(err.Error()))
		if able && !errors.Is(err, admindir.ErrHeld) {
			// That does not pass by itself.
			saveCopy(updateNote{Unusable: "whitehat can neither repair nor update itself: " + feeds.Clean(err.Error())})
		}
		return false
	}
	defer release()
	var n updateNote
	if able {
		if n, err = loadNote(); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat does not update itself:", err)
			saveCopy(updateNote{Unusable: "whitehat does not update itself: " + feeds.Clean(err.Error())})
			able = false
		} else if changed, wait := resumeUpdate(ctx, dir, n, now); changed || wait {
			return changed
		} else if n, err = loadNote(); err != nil {
			return false
		}
		if able && !reflect.DeepEqual(loadUpdate(), n) {
			saveCopy(n) // something was in the way of it
		}
	}
	if heals {
		selfHeal(ctx, dir, now)
		retaskAdmin(ctx, dir, now)
	}
	if !able {
		return false
	}
	freshenExtras()
	var version string
	var ok bool
	if rule != "off" {
		version, ok, err = ownReleases(ctx, now, false)
	}
	n.heardOf(err, now)
	if !ok {
		n.waitsFor("", now)
		return false
	}
	if why := notYet(dir, version, rule, n, now); why != "" {
		if why == notSoaked {
			n.waitsFor(version, now)
		} else {
			n.waitsFor("", now)
		}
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

// heardOf notes since when the list of releases could not be fetched, and that
// it could again: whitehat without it stays as old as it is, and says nothing.
func (n *updateNote) heardOf(err error, now time.Time) {
	before := *n
	if err == nil {
		n.NoList, n.NoListWhy = time.Time{}, ""
	} else {
		n.NoListWhy = feeds.Clean(err.Error())
		fmt.Fprintln(os.Stderr, "whitehat: the list of its releases could not be fetched:", n.NoListWhy)
		if n.NoList.IsZero() || n.NoList.After(now) {
			n.NoList = now.UTC()
		}
	}
	if !n.NoList.Equal(before.NoList) || n.NoListWhy != before.NoListWhy {
		if err := saveUpdate(*n); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat: could not note that:", err)
		}
	}
}

// finishFirst ends an update that was cut short, and takes a version back that
// does not work, before the hourly run does or reads anything else: a version
// that cannot read the charter, or that takes its seal for broken, would
// otherwise stay for good. It returns true when it changed which whitehat is
// installed: the program that called it should then end.
func finishFirst(ctx context.Context, dir string, now time.Time) bool {
	if !elevated() || notHere() != "" {
		return false
	}
	release, err := takeTurn()
	if err != nil {
		return false // keepItself says why
	}
	defer release()
	n, err := loadNote()
	if err != nil {
		return false
	}
	changed, _ := resumeUpdate(ctx, dir, n, now)
	return changed
}

// resumeUpdate goes on with the update of the note n that was cut short, and
// tries again to take back a version that does not work and could not be taken
// back. The caller has the turn, so no other whitehat is at it. changed: the
// installed program was touched. wait: not now, and nothing else should be done
// to whitehat's own files before.
func resumeUpdate(ctx context.Context, dir string, n updateNote, now time.Time) (changed, wait bool) {
	standing, _ := n.standing()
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
	case !n.underWay() && standing.State == upStuck && !standing.within(agent.ReachRetry):
		say(takeBack(ctx, dir, standing, standing.Why))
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
					say(takeBack(ctx, dir, n, "its setup did not finish"))
					return true, false
				}
			case now.Sub(n.At) < agent.Day:
				fmt.Fprintln(os.Stderr, "whitehat: its "+carrier()+" could not be fetched again, so this waits:", err)
				return false, true
			}
		}
		say(finishUpdate(ctx, dir, n, ""))
		return true, false
	case n.From == Version:
		standing.Try = n.Try
		installedNothing(standing, n.To, n.At, "it was cut short before anything was installed", false)
	default:
		n.givenUp()
	}
	return false, false
}

// givenUp forgets an update in which another version was installed, neither
// the one it came from nor the one it went to: its owner did that by hand.
func (n updateNote) givenUp() {
	saveUpdate(updateNote{Never: n.Never, Try: n.Try})
}

// putBy keeps the setup program of the version that runs now, as the way back.
// The copy beside the program (on Linux and macOS the installed program) is
// used when it is the published one; otherwise it is downloaded again.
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
	if b, err := besideOrInstalled(); err == nil {
		if _, err := keepSetup(b, want, previousSetup(Version)); err == nil {
			return want, nil
		}
	}
	_, want, err = fetchSetup(ctx, Version, sums, previousSetup(Version))
	return want, err
}

// onlyNamed removes the setup programs in whitehat's own folder that are no way
// back of the note: those of earlier updates, and what a run that was ended
// left there.
func (n updateNote) onlyNamed() {
	keep := []string{previousSetup(n.From)}
	if n.Before != nil {
		keep = append(keep, previousSetup(n.Before.From))
	}
	there, _ := filepath.Glob(filepath.Join(adminDir(), updateFolder, "*"+keptEnd()))
	for _, p := range there {
		if !slices.Contains(keep, filepath.Base(p)) {
			os.Remove(p)
		}
	}
}

// notSigned is the error of a release whose list its owner did not sign.
type notSigned struct{ error }

// fetchRelease fetches the setup program of a release its owner signed. want
// is its hash and program that of the whitehat it installs, both from the
// signed list.
func fetchRelease(ctx context.Context, version string) (path, want, program string, err error) {
	sums, unsigned, err := signedSums(ctx, version)
	if err != nil {
		return "", "", "", fmt.Errorf("the list of hashes of release %s could not be fetched: %w", version, err)
	}
	if unsigned != "" {
		return "", "", "", notSigned{fmt.Errorf("release %s is not installed: %s", version, unsigned)}
	}
	if program = sums[selfcheck.ExeName(thisOS, thisArch)]; program == "" {
		return "", "", "", fmt.Errorf("the signed list of release %s does not name %s", version, selfcheck.ExeName(thisOS, thisArch))
	}
	path, want, err = fetchSetup(ctx, version, sums, kept("update", version))
	return path, want, program, err
}

// installRelease installs one newer release, checks it, and takes it back
// when it does not work. asked: a person started it. changed says whether the
// installed program was touched at all. The caller has the turn.
func installRelease(ctx context.Context, dir, version string, last updateNote, asked bool, now time.Time) (changed bool, err error) {
	if !selfcheck.Released(version) || collect.CompareDotted(version, Version) <= 0 {
		return false, fmt.Errorf("%s is not a newer release than %s", version, Version)
	}
	n := updateNote{From: Version, To: version, At: now.UTC(), Asked: asked, Never: last.Never, Try: last.Try}
	if b, ok := last.standing(); ok {
		b.Before, b.Never, b.Try = nil, nil, failedTry{}
		n.Before = &b
	}
	told := false
	fail := func(err error) (bool, error) {
		installedNothing(last, version, now, err.Error(), told)
		return false, err
	}
	doing("fetching release " + version + " and checking its owner's signature")
	path, want, program, err := fetchRelease(ctx, version)
	if path != "" {
		defer os.Remove(path)
	}
	if err != nil {
		if u := (notSigned{}); errors.As(err, &u) && !(last.Try.To == version && last.Try.UnsignedTold) {
			told = true
			tellAway(ctx, dir, notify.Unsigned, 1)
		}
		return fail(err)
	}
	doing("putting the " + carrier() + " of " + Version + " by, as the way back")
	if n.Previous, err = putBy(ctx); err != nil {
		return fail(fmt.Errorf("there would be no way back, so nothing was installed: %w", err))
	}
	n.asBefore(ctx, dir, now)
	if ctx.Err() != nil {
		return fail(errors.New("it was stopped before anything was installed"))
	}
	if exe, err := ownFile(); err == nil && replacedSince(exe) {
		return false, errReplaced // by its owner, while this one was fetched
	}
	if err := n.to(upInstalling, ""); err != nil {
		return false, fmt.Errorf("the update could not be noted, so nothing was installed: %w", err)
	}
	// From here on the installed program changes: the setup program comes to
	// its end even when the person stops this run.
	doing("installing it")
	if err := runSetup(context.WithoutCancel(ctx), path, want); err != nil {
		switch installedVersion(ctx) {
		case Version: // nothing was replaced
			return fail(err)
		case version:
			// The new program is there and the rest may not be. That is what a
			// computer that went to sleep or was shut down meanwhile looks like,
			// so it says nothing about the version: the setup program is run
			// once more later (resumeUpdate).
			return true, fmt.Errorf("release %s was put there, and its setup did not come to its end (%w). One of the next hourly runs does it once more; or, in half an hour, run: whitehat update -apply", version, err)
		}
		return true, takeBack(ctx, dir, n, "its setup did not finish")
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
	v, ok := strings.CutPrefix(strings.TrimSpace(out), "whitehat ")
	if !ok {
		return ""
	}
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
		program = sums[selfcheck.ExeName(thisOS, thisArch)]
	}
	problem := worksHere(ctx, dir, n, program)
	if ctx.Err() != nil {
		return fmt.Errorf("release %s is installed, but trying it out was stopped. The next hourly run does that again; or run: whitehat update -apply", n.To)
	}
	if problem != "" {
		return takeBack(ctx, dir, n, problem)
	}
	n.Never = slices.DeleteFunc(n.Never, func(v string) bool { return v == n.To })
	n.Before, n.Try = nil, failedTry{}
	if err := n.to(upDone, ""); err != nil {
		return err
	}
	n.onlyNamed()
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
	if v := installedVersion(ctx); v != "" && v != n.From && v != n.To {
		n.givenUp()
		return fmt.Errorf("whitehat %s was installed while release %s was tried out, so it stays and that update ended there", v, n.To)
	}
	if n.Try.To == n.To {
		n.Try = failedTry{}
	}
	if !slices.Contains(n.Never, n.To) {
		n.Never = append(n.Never, n.To)
		if len(n.Never) > 20 {
			n.Never = n.Never[len(n.Never)-20:]
		}
	}
	told := n.Back != ""
	n.to(upUndoing, feeds.Clean(problem))
	doing("putting " + n.From + " back in place of " + n.To + " (" + n.Why + ")")
	err := runSetup(ctx, filepath.Join(adminDir(), updateFolder, previousSetup(n.From)), n.Previous)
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
	n.onlyNamed()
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
	if _, err := ask(2*time.Minute, "charter", "-env", dir); err != nil && n.Charter {
		return "it cannot read your charter, or takes its seal for broken"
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
	before, _ := ownTask(tasks, health.RoundTask)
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
			broken = ok && (ranSince(t, began) || t.Runs > before.Runs) && !strings.EqualFold(t.State, "Running") && !health.Fine(t.Result)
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
	return !ok || !strings.EqualFold(t.State, "Running") && !ranSince(t, began) && t.Runs == 0
}

// asBefore notes what ran by itself here before an update, so that a version
// is not blamed for what did not work before it either.
func (n *updateNote) asBefore(ctx context.Context, dir string, now time.Time) {
	if dir == "" {
		return
	}
	if _, err := charter.Load(filepath.Join(dir, "CHARTER.md")); err == nil {
		n.Charter = sealGate(dir) == nil
	}
	if st, ok := watch.LoadStatus(dir); ok {
		n.Watched = st.Running(now)
	}
	if tasks, err := listTasks(ctx); err == nil {
		t, ok := ownTask(tasks, health.RoundTask)
		n.Rounds = ok && t.Ran() && health.Fine(t.Result)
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
		if !time.Now().Before(end) {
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
		if n.TakenBack {
			return fmt.Sprintf("You took the update to %s back at %s, and %s was installed again. It is not installed by itself again.", n.To, at, n.From)
		}
		return fmt.Sprintf("The update to %s at %s was taken back, and %s was installed again: %s. It is not tried again by itself.", n.To, at, n.From, why)
	case upStuck:
		return fmt.Sprintf("The update to %s at %s went wrong: %s; and %s could not be put back: %s. Install whitehat again from its release page.", n.To, at, why, n.From, strings.TrimSuffix(n.Back, "."))
	}
	return ""
}

// text is how a try that installed nothing went, or "".
func (t failedTry) text() string {
	if t.To == "" || collect.CompareDotted(t.To, Version) <= 0 {
		return ""
	}
	return fmt.Sprintf("The update to %s at %s was not installed: %s.", t.To, t.At.UTC().Format("2006-01-02 15:04 UTC"), strings.TrimSuffix(t.Why, "."))
}

// updateTrouble is what the owner should hear of the last update: a version
// that does not work and is still installed; an update that began and that
// nothing finishes; of the last week, one that was taken back or that did not
// go through time after time; and that whitehat cannot find out whether there
// is a newer release. An update the owner took back is no trouble.
func updateTrouble(n updateNote, now time.Time) string {
	var say []string
	if n.Unusable != "" {
		say = append(say, n.Unusable)
	}
	if s, ok := n.standing(); ok && s.State == upStuck {
		say = append(say, updateText(s))
	}
	lately := func(at time.Time) bool { return now.Sub(at) <= 7*agent.Day }
	switch {
	case n.underWay() && (n.From == Version || n.To == Version) && !n.busy() && now.Sub(n.At) > agent.Day:
		say = append(say, updateText(n)+" To finish it: "+asAdminHint("update -apply"))
	case n.State == upUndone && n.From == Version && !n.TakenBack && lately(n.At):
		say = append(say, updateText(n))
	}
	if n.Try.Tries >= updateTries && lately(n.Try.At) && n.Try.text() != "" {
		say = append(say, n.Try.text())
	}
	if !n.NoList.IsZero() && !lately(n.NoList) {
		say = append(say, fmt.Sprintf("Since %s whitehat could not find out whether a newer release of it is published: %s.", n.NoList.UTC().Format("2006-01-02"), strings.TrimSuffix(n.NoListWhy, ".")))
	}
	return strings.Join(say, " ")
}

// cmdUpdate is "whitehat update".
func cmdUpdate(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (its charter says whether whitehat updates itself; the new version is also checked against it)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data, whose list of releases is read when neither -apply nor -undo is given")
	apply := fs.Bool("apply", false, "install the newest release now, check that it works, and put this version back if it does not (needs administrator rights)")
	undo := fs.Bool("undo", false, "put the version from before the last update back (needs administrator rights)")
	auto := fs.String("auto", "", "yes, no or follow: whether whitehat installs its own newer releases by itself. It writes the one row self_update of your charter, and asks for the passphrase when the charter is sealed")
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
	if *auto != "" {
		// What goes by that row is the hourly task, so without -env the folder
		// it looks after is the one that is meant.
		named := false
		fs.Visit(func(f *flag.Flag) { named = named || f.Name == "env" })
		if tasks, err := listTasks(ctx); err == nil && !named {
			if had, _, _ := health.Set(tasks, installedCopy()); had != "" {
				*env = had
			}
		}
	}
	dir, rule := "", "off"
	var unread error // why the charter cannot be read
	if *env != "" {
		if dir, err = filepath.Abs(*env); err != nil {
			return err
		}
		if c, err := charter.Load(filepath.Join(dir, "CHARTER.md")); err != nil {
			unread = err
		} else {
			rule = c.Rules.SelfUpdate
		}
	}
	now := time.Now().UTC()
	if *apply && *undo || *auto != "" && (*apply || *undo) {
		return fmt.Errorf("-apply, -undo and -auto do not go together")
	}
	if *auto != "" {
		return setAuto(ctx, dir, *auto, now)
	}
	if !*apply && !*undo {
		updateStatus(dir, rule, *data, now)
		return unread
	}
	if why := notHere(); why != "" {
		return errors.New(why)
	}
	if !elevated() {
		return fmt.Errorf("this needs administrator rights. Run it %s, or press \"Update now\" on the page", asAdminHint("update "+map[bool]string{true: "-apply", false: "-undo"}[*apply]))
	}
	release, err := takeTurn()
	if errors.Is(err, admindir.ErrHeld) {
		return fmt.Errorf("another whitehat is updating or repairing itself right now; see how it ended with: whitehat update")
	}
	if err != nil {
		return err
	}
	defer release()
	n, err := loadNote()
	if err != nil {
		return err
	}
	if n.setupMayRun() {
		return fmt.Errorf("the setup program of an update that was cut short may still be running; try again in half an hour")
	}
	// A version that cannot read the charter can still be taken back, and an
	// update that was cut short ended. A new one needs the charter: the new
	// version is tried out on it.
	if unread != nil {
		if *apply && !n.underWay() {
			return unread
		}
		fmt.Fprintln(os.Stderr, "whitehat: the charter cannot be read, which does not stop this:", unread)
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
	for _, t := range []string{n.Unusable, updateText(n), n.Try.text()} {
		if t != "" {
			fmt.Println(t)
		}
	}
	if rule == "follow" {
		if t := followTrouble(dir, now); t != "" {
			fmt.Println(t)
		}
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
		fmt.Println("To install it now, " + asAdminHint("update -apply"))
		return
	}
	fmt.Println("The hourly task with administrator rights installs it by itself, where whitehat starts with the computer (whitehat tasks -register).")
}

// undoUpdate is "whitehat update -undo".
func undoUpdate(ctx context.Context, dir string, n updateNote) error {
	n, ok := n.standing()
	if !ok || n.From == "" || n.Previous == "" || n.State != upDone && n.State != upStuck && !n.underWay() {
		return fmt.Errorf("there is no update to take back: whitehat has no note of putting %s here itself", Version)
	}
	n.TakenBack = true
	err := takeBack(ctx, dir, n, "you took it back")
	if n, _ = loadNote(); n.State != upUndone {
		return err
	}
	fmt.Println(updateText(n))
	return nil
}

// applyUpdate is "whitehat update -apply".
func applyUpdate(ctx context.Context, dir string, n updateNote, now time.Time) error {
	fmt.Println("This is whitehat " + Version + ". Keep this window open until it says how it went.")
	if n.underWay() {
		to := n.To
		changed, wait := resumeUpdate(ctx, dir, n, now)
		if wait {
			return fmt.Errorf("the update to %s that was cut short could not be finished now; try again later", to)
		}
		var err error
		if n, err = loadNote(); err != nil {
			return err
		}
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
	n, _ = loadNote()
	fmt.Println(updateText(n))
	return nil
}
