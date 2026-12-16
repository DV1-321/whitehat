package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/agent"
	"whitehat/internal/collect"
	"whitehat/internal/feeds"
	"whitehat/internal/notify"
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

// installed reports whether exe is an installed copy: one in a folder that
// only administrators should be able to change.
func installed(exe string) bool {
	p := strings.ToLower(filepath.ToSlash(exe))
	if runtime.GOOS == "windows" {
		return strings.Contains(p, "/program files/")
	}
	return strings.HasPrefix(p, "/usr/") || strings.HasPrefix(p, "/opt/")
}

// selfLook runs the check once.
func selfLook(ctx context.Context, now time.Time) (selfcheck.Result, map[string]string, error) {
	exe, err := selfExe()
	if err != nil {
		return selfcheck.Result{}, nil, err
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	opt := selfcheck.Options{Exe: exe, Version: Version, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		Folder: admindir.Problem, Installed: installed(exe), Now: now}
	if selfcheck.Released(Version) {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		b, err := selfFetch(ctx, selfcheck.SumsURL(Version), sumsMost)
		if err != nil {
			opt.SumsErr = fmt.Errorf("%s", feeds.Clean(err.Error()))
		} else {
			opt.Sums = selfcheck.ParseSums(b)
		}
	}
	return selfcheck.Check(opt), opt.Sums, nil
}

// selfRepair puts the published files of this release back: it downloads the
// release's setup program, compares it with the release's published hash,
// and runs it. It needs administrator rights and an installed copy.
func selfRepair(ctx context.Context, sums map[string]string) error {
	switch {
	case runtime.GOOS != "windows":
		return fmt.Errorf("whitehat repairs itself on Windows only so far; install release %s again from %s", Version, feeds.ReleasesPage)
	case !selfcheck.Released(Version):
		return fmt.Errorf("this is a build of your own (%s), and there is no release to put back", Version)
	case !collect.Elevated():
		return fmt.Errorf("this needs administrator rights; run it from an elevated prompt, or press \"Self-repair\" on the page")
	}
	name := selfcheck.SetupName(Version)
	want := sums[name]
	if want == "" {
		return fmt.Errorf("release %s publishes no hash for %s, so whitehat does not run it", Version, name)
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	b, err := selfFetch(dctx, selfcheck.Base+"v"+Version+"/"+name, setupMost)
	if err != nil {
		return fmt.Errorf("the setup program of release %s could not be fetched: %s", Version, feeds.Clean(err.Error()))
	}
	// Kept where only administrators can change it, from the hash check to
	// the run.
	dir := admindir.Dir()
	if dir == "" {
		return fmt.Errorf("Windows does not say where its ProgramData folder is")
	}
	if err := admindir.Ensure(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, "repair-"+Version+".exe")
	if err := safefile.Write(path, b, 0o700); err != nil {
		return err
	}
	defer os.Remove(path)
	if why := admindir.Problem(path); why != "" {
		return fmt.Errorf("%s could be changed without administrator rights (%s), so whitehat does not run it", path, why)
	}
	got, err := selfcheck.Sum(path)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("the setup program that was fetched is not the published one (its hash is %s, the release says %s); nothing was run", got, want)
	}
	rctx, cancel2 := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel2()
	out, err := exec.CommandContext(rctx, path, "-quiet").CombinedOutput()
	if err != nil {
		return fmt.Errorf("the setup program did not finish: %v: %s", err, feeds.Clean(lastLine(string(out))))
	}
	return nil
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
	Text    string    `json:"text"`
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
	b, _ := json.Marshal(selfNote{At: r.At, Version: r.Version, Bad: r.Bad(), Text: r.Text()})
	os.MkdirAll(filepath.Join(dir, agent.Dir), 0o750)
	safefile.Write(filepath.Join(dir, agent.Dir, selfFile), append(b, '\n'), 0o640)
}

// selfStep is the round's look at whitehat's own files: every six hours, and
// at once after an update. It tells the owner's phone when they first differ.
func selfStep(ctx context.Context, dir string, dry bool, now time.Time) (agent.Step, bool) {
	last := loadSelfNote(dir)
	if last.Version == Version && now.Sub(last.At) < selfEvery && !last.At.After(now) {
		return agent.Step{}, false
	}
	s := agent.Step{ID: "self", Why: "whitehat compares its own program files with the published release every six hours"}
	if dry {
		fmt.Println("would: compare whitehat's own program files with the published release")
		return s, false
	}
	r, _, err := selfLook(ctx, now)
	if err != nil {
		s.Note = feeds.Clean(err.Error())
		return s, true
	}
	saveSelfNote(dir, r)
	s.OK = !r.Bad()
	switch {
	case r.Bad():
		s.Note = "whitehat's own files are not the published ones, or its folder can be changed; run: whitehat selfcheck"
		if !last.Bad || last.Version != Version {
			tellAway(ctx, dir, notify.Self, 1)
		}
	case r.Skipped != "":
		s.Note = "not compared: " + r.Skipped
	default:
		s.Note = lastLine(r.Text())
	}
	return s, true
}

// selfHeal is the hourly task's part, with administrator rights: where the
// charter says self_repair: alone and a program file differs from the
// published one, the release's files are put back.
func selfHeal(ctx context.Context, dir string, now time.Time) {
	r, sums, err := selfLook(ctx, now)
	if err != nil || !r.Differs() {
		return
	}
	saveSelfNote(dir, r)
	fmt.Fprint(os.Stderr, r.Text())
	if err := selfRepair(ctx, sums); err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: could not repair itself:", err)
		tellAway(ctx, dir, notify.Self, 1)
		return
	}
	fmt.Fprintln(os.Stderr, "whitehat: put the published files of release "+Version+" back.")
	tellAway(ctx, dir, notify.Repaired, 1)
}

// cmdSelfcheck is "whitehat selfcheck".
func cmdSelfcheck(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("selfcheck", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (optional: the result is noted there for the page)")
	repair := fs.Bool("repair", false, "when a program file differs from the published one: download this release's setup program, check it against the published hash, and run it (needs administrator rights)")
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
	fmt.Println("Fetching the setup program of release " + Version + " and checking it against the published hash...")
	if err := selfRepair(ctx, sums); err != nil {
		return err
	}
	fmt.Println("The published files of release " + Version + " were put back. Run \"whitehat selfcheck\" to see for yourself.")
	return nil
}
