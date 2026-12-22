package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/agent"
	"whitehat/internal/collect"
	"whitehat/internal/feeds"
	"whitehat/internal/hidden"
	"whitehat/internal/notify"
	"whitehat/internal/relsign"
	"whitehat/internal/safefile"
	"whitehat/internal/selfcheck"
)

// whitehat checks its own program files against the release it says it is
// (internal/selfcheck): when a person asks ("whitehat selfcheck"), in a round
// of the agent, and in the hourly task with administrator rights, which may
// also put the published files back where the charter says self_repair: alone.

const (
	selfFile  = "selfcheck.json"
	selfEvery = 6 * time.Hour
	// sumsMost and setupMost bound what is fetched from the release page.
	sumsMost  = 64 << 10
	setupMost = 128 << 20
)

// selfFetch fetches one file of a release; a test puts its own here.
var selfFetch = func(ctx context.Context, url string, limit int64) ([]byte, error) {
	return selfcheck.Fetch(ctx, url, "whitehat/"+Version, limit)
}

// selfExe is the program that is running; a test puts its own here.
var selfExe = os.Executable

// ownFile is the file of the program that is running.
func ownFile() (string, error) {
	exe, err := selfExe()
	if err != nil {
		return "", err
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	return exe, nil
}

// fileStamp tells one file at a path from the next one there.
func fileStamp(path string) string {
	st, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprint(st.Size(), st.ModTime().UnixNano())
}

// startedFrom is the program file as it was when this program started. An
// update replaces the file while an older whitehat is still running (a page,
// a round, the threat news); that one must not hold the new file against its
// own release's list.
var startedFrom = func() (s struct{ path, stamp string }) {
	if p, err := ownFile(); err == nil {
		s.path, s.stamp = p, fileStamp(p)
	}
	return s
}()

// errReplaced: the program file is not the one this program was started from.
var errReplaced = errors.New("whitehat was installed anew while this one ran, so it does not judge the new files; run it again")

func replacedSince(exe string) bool {
	return startedFrom.path == exe && startedFrom.stamp != "" && fileStamp(exe) != startedFrom.stamp
}

// installed reports whether exe is an installed copy: one in a folder that
// only administrators should be able to change.
func installed(exe string) bool {
	p := strings.ToLower(filepath.ToSlash(exe))
	if thisOS == "windows" {
		return strings.Contains(p, "/program files/")
	}
	return strings.HasPrefix(p, "/usr/") || strings.HasPrefix(p, "/opt/whitehat/")
}

// What these functions ask of the computer; a test puts its own here.
var (
	releaseKeys  = relsign.Keys
	elevated     = collect.Elevated
	adminDir     = admindir.Dir
	adminEnsure  = admindir.Ensure
	adminPrivate = admindir.EnsurePrivate
	adminProblem = admindir.Problem
	thisOS       = runtime.GOOS
	// runProgram runs one of whitehat's own programs and returns what it said.
	runProgram = func(ctx context.Context, path string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, path, args...)
		hidden.Console(cmd) // a setup program is not ended with this window
		cmd.WaitDelay = 10 * time.Second
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
)

// signedSums fetches the list of hashes of a release and checks that the
// owner signed it for that version. unsigned says why the list is not the
// owner's word; sums is then nil. err: it could not be fetched.
func signedSums(ctx context.Context, version string) (sums map[string]string, unsigned string, err error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	list, err := selfFetch(ctx, selfcheck.SumsURL(version), sumsMost)
	if err != nil {
		return nil, "", err
	}
	sig, err := selfFetch(ctx, selfcheck.SigURL(version), relsign.MaxBytes)
	if errors.Is(err, selfcheck.ErrNotThere) {
		return nil, "the release publishes no signature", nil
	}
	if err != nil {
		return nil, "", err
	}
	if _, err := relsign.Verify(releaseKeys(), version, list, sig); err != nil {
		return nil, err.Error(), nil
	}
	return selfcheck.ParseSums(list), "", nil
}

// selfLook runs the check once.
func selfLook(ctx context.Context, now time.Time) (selfcheck.Result, map[string]string, error) {
	exe, err := ownFile()
	if err != nil {
		return selfcheck.Result{}, nil, err
	}
	opt := selfcheck.Options{Exe: exe, Version: Version, GOOS: thisOS, GOARCH: thisArch,
		Folder: adminProblem, Installed: installed(exe), Now: now}
	if selfcheck.Released(Version) {
		var err error
		if opt.Sums, opt.Unsigned, err = signedSums(ctx, Version); err != nil {
			opt.SumsErr = fmt.Errorf("%s", feeds.Clean(err.Error()))
		}
	}
	r := selfcheck.Check(opt)
	if replacedSince(exe) { // asked last: it may have happened meanwhile
		return selfcheck.Result{}, nil, errReplaced
	}
	return r, opt.Sums, nil
}

// setupSum is the hash the signed list sums names for what is kept of a
// release on this system (carrier.go).
func setupSum(version string, sums map[string]string) (string, error) {
	want := sums[carrierName(version)]
	if want == "" {
		return "", fmt.Errorf("release %s names no hash for %s in a list signed by its owner, so whitehat does not run it", version, carrierName(version))
	}
	return want, nil
}

// fetchSetup downloads what a release brings for this system (its setup
// program; on Linux and macOS its package, of which the program is kept),
// checks it against the signed list sums, and puts it under name in whitehat's
// own folder, where only administrators can change it.
func fetchSetup(ctx context.Context, version string, sums map[string]string, name string) (path, want string, err error) {
	if want, err = setupSum(version, sums); err != nil {
		return "", "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	file := carrierName(version)
	if !bySetup() {
		file = selfcheck.ZipName(version, thisOS, thisArch)
	}
	b, err := selfFetch(ctx, selfcheck.Base+"v"+version+"/"+file, setupMost)
	if err != nil {
		return "", "", fmt.Errorf("the %s of release %s could not be fetched: %s", carrier(), version, feeds.Clean(err.Error()))
	}
	if !bySetup() {
		// The package is checked before it is opened: what reads it runs as
		// root.
		if h := sha256.Sum256(b); hex.EncodeToString(h[:]) != sums[file] {
			return "", "", fmt.Errorf("the package of release %s is not the one its owner signed; nothing was opened", version)
		}
		if b, err = selfcheck.Unpack(b, version, thisOS, thisArch, setupMost); err != nil {
			return "", "", err
		}
	}
	path, err = keepSetup(b, want, name)
	return path, want, err
}

// keepSetup writes b, a setup program or (Linux, macOS) a whitehat program,
// which must have the hash want, under name in whitehat's own folder for
// administrators only.
func keepSetup(b []byte, want, name string) (string, error) {
	h := sha256.Sum256(b)
	if got := hex.EncodeToString(h[:]); got != want {
		return "", fmt.Errorf("the %s is not the one its owner signed (its hash is %s, the signed list says %s); nothing was run", carrier(), got, want)
	}
	dir, err := updateDir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	return path, safefile.Write(path, b, 0o700)
}

// runSetup installs the file kept in whitehat's own folder, after checking
// that it is still the one with the hash want and that nobody without
// administrator rights could change it: a setup program is run, a program is
// put in place of the installed one.
func runSetup(ctx context.Context, path, want string) error {
	if why := adminProblem(path); why != "" {
		return fmt.Errorf("%s could be changed without administrator rights (%s), so whitehat does not run it", path, why)
	}
	got, err := selfcheck.Sum(path)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%s is not the %s its owner signed (its hash is %s, not %s); nothing was run", path, carrier(), got, want)
	}
	if !bySetup() {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return putInPlace(ctx, b)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	if out, err := runProgram(ctx, path, "-quiet"); err != nil {
		return fmt.Errorf("the setup program did not finish: %v: %s", err, feeds.Clean(lastLine(out)))
	}
	return nil
}

// selfRepair puts the published files of this release back: it downloads the
// release again, checks it against the list its owner signed, and installs
// it. It needs administrator rights and an installed copy.
func selfRepair(ctx context.Context, sums map[string]string) error {
	switch {
	case !selfcheck.Released(Version):
		return fmt.Errorf("this is a build of your own (%s), and there is no release to put back", Version)
	case !bySetup() && !isInstalled():
		return fmt.Errorf("this is not the installed whitehat, so there is nothing to put right here; releases are at %s", feeds.ReleasesPage)
	case !elevated():
		return fmt.Errorf("this needs administrator rights. Run it %s, or press \"Self-repair\" on the page", asAdminHint("selfcheck -repair"))
	}
	path, want, err := fetchSetup(ctx, Version, sums, kept("repair", Version))
	if path != "" {
		defer os.Remove(path)
	}
	if err != nil {
		return err
	}
	if exe, err := ownFile(); err == nil && replacedSince(exe) {
		return errReplaced // by its owner, while this was fetched
	}
	return runSetup(ctx, path, want)
}

func lastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(l[len(l)-1])
}

// selfNote is what the last check in a round found, for the page.
type selfNote struct {
	At      time.Time `json:"at"`
	Version string    `json:"version"`
	Bad     bool      `json:"bad"`
	// Kinds is what was wrong: unsigned, files, folder.
	Kinds []string `json:"kinds,omitempty"`
	Text  string   `json:"text"`
}

// wrong names what is wrong in r.
func wrong(r selfcheck.Result) (kinds []string) {
	if r.Unsigned != "" {
		kinds = append(kinds, "unsigned")
	}
	if r.Differs() {
		kinds = append(kinds, "files")
	}
	if r.Folder != "" {
		kinds = append(kinds, "folder")
	}
	return kinds
}

// news is what is wrong in r and was not in the note before it: what the
// owner has not been told yet.
func (last selfNote) news(r selfcheck.Result) (kinds []string) {
	for _, k := range wrong(r) {
		if last.Version != Version || !slices.Contains(last.Kinds, k) {
			kinds = append(kinds, k)
		}
	}
	return kinds
}

func loadSelfNote(dir string) selfNote {
	var n selfNote
	b, err := os.ReadFile(filepath.Join(dir, agent.Dir, selfFile))
	if err != nil || len(b) > 1<<16 || json.Unmarshal(b, &n) != nil {
		return selfNote{}
	}
	return n
}

func saveSelfNote(dir string, r selfcheck.Result) {
	b, _ := json.Marshal(selfNote{At: r.At, Version: r.Version, Bad: r.Bad(), Kinds: wrong(r), Text: r.Text()})
	safefile.MkdirAll(filepath.Join(dir, agent.Dir), 0o750)
	safefile.Write(filepath.Join(dir, agent.Dir, selfFile), append(b, '\n'), 0o640)
}

// selfStep is the round's look at whitehat's own files: every six hours, and
// at once after an update, but not while an update is under way. It tells the
// owner's phone when something is wrong that was not before.
func selfStep(ctx context.Context, dir string, dry bool, now time.Time) (agent.Step, bool) {
	last := loadSelfNote(dir)
	if last.Version == Version && now.Sub(last.At) < selfEvery && !last.At.After(now) {
		return agent.Step{}, false
	}
	if loadUpdate().busy() {
		return agent.Step{}, false
	}
	s := agent.Step{ID: "self", Why: "whitehat compares its own program files with the published release every six hours"}
	if dry {
		fmt.Println("would: compare whitehat's own program files with the published release")
		return s, false
	}
	r, _, err := selfLook(ctx, now)
	if errors.Is(err, errReplaced) {
		return agent.Step{}, false
	}
	if err != nil {
		s.Note = feeds.Clean(err.Error())
		return s, true
	}
	saveSelfNote(dir, r)
	s.OK = !r.Bad()
	switch {
	case r.Unsigned != "":
		s.Note = "the list of hashes of its release cannot be trusted: " + feeds.Clean(r.Unsigned)
	case r.Bad():
		s.Note = "whitehat's own files are not the published ones, or its folder can be changed; run: whitehat selfcheck"
	case r.Skipped != "":
		s.Note = "not compared: " + r.Skipped
	default:
		s.Note = lastLine(r.Text())
	}
	news := last.news(r)
	if slices.Contains(news, "unsigned") {
		tellAway(ctx, dir, notify.Unsigned, 1)
	}
	if slices.Contains(news, "files") || slices.Contains(news, "folder") {
		tellAway(ctx, dir, notify.Self, 1)
	}
	return s, true
}

// selfHeal is the hourly task's part, with administrator rights: where the
// charter says self_repair: alone and a program file differs from the
// published one, the release's files are put back. The caller has the turn
// (takeTurn).
func selfHeal(ctx context.Context, dir string, now time.Time) {
	r, sums, err := selfLook(ctx, now)
	if err != nil || !r.Differs() {
		return
	}
	news := loadSelfNote(dir).news(r)
	saveSelfNote(dir, r)
	fmt.Fprint(os.Stderr, r.Text())
	if err := selfRepair(ctx, sums); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not repair itself:", err)
		if len(news) > 0 && !errors.Is(err, errReplaced) { // else the owner was told before
			tellAway(ctx, dir, notify.Self, 1)
		}
		return
	}
	fmt.Fprintln(os.Stderr, "whitehat: put the published files of release "+Version+" back.")
	tellAway(ctx, dir, notify.Repaired, 1)
}

// cmdSelfcheck is "whitehat selfcheck".
func cmdSelfcheck(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("selfcheck", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (optional: the result is noted there for the page)")
	repair := fs.Bool("repair", false, "when a program file differs from the published one: fetch this release again, check it against the list its owner signed, and put it in place (needs administrator rights)")
	pause := fs.Bool("pause", false, "wait for Enter before exiting (used when started from the button page)")
	parse(fs, args)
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
	now := time.Now().UTC()
	r, sums, err := selfLook(ctx, now)
	if err != nil {
		return err
	}
	fmt.Print(r.Text())
	if *env != "" {
		saveSelfNote(*env, r)
	}
	if !*repair {
		if r.Bad() {
			return fmt.Errorf("whitehat's own files need a look")
		}
		return nil
	}
	if !r.Differs() {
		fmt.Println("Nothing to repair.")
		return nil
	}
	release, err := takeTurn()
	if err != nil {
		return fmt.Errorf("nothing was repaired: %w", err)
	}
	defer release()
	n, err := loadNote()
	if err != nil {
		return fmt.Errorf("nothing was repaired: %w", err)
	}
	if n.underWay() {
		return fmt.Errorf("an update of whitehat has not ended yet, and nothing was repaired; finish it with: whitehat update -apply")
	}
	fmt.Println("Fetching release " + Version + " again and checking it against the list its owner signed...")
	if err := selfRepair(ctx, sums); err != nil {
		return err
	}
	fmt.Println("The published files of release " + Version + " were put back. Run \"whitehat selfcheck\" to see for yourself.")
	return nil
}
