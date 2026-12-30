package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/feeds"
	"whitehat/internal/health"
	"whitehat/internal/safefile"
	"whitehat/internal/setup"
	"whitehat/internal/startup"
)

// "whitehat install" is the setup program of Linux and macOS. It puts the
// program it is run from where only root can change it (/opt/whitehat), with
// osquery beside it, makes an entry in the menu, and asks the two questions
// the setup program for Windows asks too: whether whitehat starts with the
// computer, and whether it keeps itself up to date. "-remove" takes all of it
// away again; environment folders are never touched.

// Where an install puts what it adds besides the program; a test names
// folders of its own.
var (
	binLink  = "/usr/local/bin/whitehat"
	menuFile = "/usr/share/applications/whitehat.desktop"
	macApp   = "/Applications/Tenkai whitehat.app"
	// linkProblem says why a command in that folder could be replaced by
	// somebody without root's rights.
	linkProblem = admindir.Problem
	// placeProblem says the same of a folder and all those it lies in.
	placeProblem = collect.BinaryProblem
	// fetchOsquery downloads osquery for this computer.
	fetchOsquery = func(ctx context.Context) ([]byte, error) {
		url, sha, err := setup.OsqueryUnix(thisOS, thisArch)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		defer cancel()
		return setup.Fetch(ctx, &http.Client{}, url, sha)
	}
	// hasOsquery is the version of the osquery that is installed, or "".
	hasOsquery = func(ctx context.Context, exe string) string {
		if collect.BinaryProblem(exe) != "" {
			return ""
		}
		out, err := exec.CommandContext(ctx, exe, "-S", "--version").Output()
		f := strings.Fields(string(out))
		if err != nil || len(f) == 0 {
			return ""
		}
		return f[len(f)-1]
	}
)

func cmdInstall(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	starts := fs.String("startup", "", "yes or no: have whitehat start when the computer is switched on, without asking (no stops that)")
	updates := fs.String("updates", "", "yes or no: have whitehat keep itself up to date, without asking (it writes the one row self_update of your charter)")
	alone := fs.String("alone", "", "yes or no: have whitehat take care of the safe things by itself, without asking (it writes the rows "+strings.Join(charter.Recommended, ", ")+" of your charter)")
	env := fs.String("env", "", "environment folder (without it: the one whitehat looks after now, else \"whitehat\" in your home folder, made on first use)")
	model := fs.String("model", "", "the local model for the agent's round, if you want one")
	quiet := fs.Bool("quiet", false, "ask nothing")
	skip := fs.Bool("skip-osquery", false, "do not download osquery (whitehat cannot read this computer without it)")
	remove := fs.Bool("remove", false, "take whitehat off this computer again; your environment folder stays")
	asker := fs.String("for", "", "used by whitehat itself: the account that asked for this")
	parse(fs, args)
	said := setup.Switches{Startup: *starts, Updates: *updates, Alone: *alone}
	for name, v := range map[string]string{"startup": said.Startup, "updates": said.Updates, "alone": said.Alone} {
		if _, _, err := setup.Given(name, v); err != nil {
			return err
		}
	}
	if thisOS != "linux" && thisOS != "darwin" {
		return errors.New("this is for Linux and macOS. On Windows whitehat has a setup program, whitehat-setup-<version>-windows-amd64.exe: " + feeds.ReleasesPage)
	}
	if *env != "" {
		abs, err := filepath.Abs(*env)
		if err != nil {
			return err
		}
		*env = abs
	}
	again := []string{"install", "-for", whoami()}
	for _, f := range []struct{ name, value string }{{"-startup", *starts}, {"-updates", *updates}, {"-alone", *alone}, {"-env", *env}, {"-model", *model}} {
		if f.value != "" {
			again = append(again, f.name, f.value)
		}
	}
	for name, on := range map[string]bool{"-quiet": *quiet, "-skip-osquery": *skip, "-remove": *remove} {
		if on {
			again = append(again, name)
		}
	}
	if did, err := asAdmin(again); did || err != nil {
		return err
	}
	if *remove {
		return uninstall(ctx, os.Stdout)
	}
	var in *bufio.Reader // nobody to ask
	if st, err := os.Stdin.Stat(); !*quiet && err == nil && st.Mode()&os.ModeCharDevice != 0 {
		in = bufio.NewReader(os.Stdin)
	}
	return install(ctx, os.Stdout, in, installing{said: said, env: *env, model: *model, asker: *asker, skip: *skip})
}

// installing is what an install was asked for.
type installing struct {
	said              setup.Switches
	env, model, asker string
	skip              bool // no osquery
}

func install(ctx context.Context, w io.Writer, in *bufio.Reader, want installing) error {
	who, err := forWhom(want.asker)
	if err != nil {
		return err
	}
	self, err := selfExe()
	if err != nil {
		return err
	}
	dst := installPath()
	if err := placeFor(filepath.Dir(dst)); err != nil {
		return err
	}
	fmt.Fprintf(w, "Installing whitehat %s to %s, for %s\n", Version, filepath.Dir(dst), who.Name)
	before := want.before(ctx, who)
	choice, err := setup.Ask(in, w, before, want.said)
	if err != nil {
		return err
	}
	if in != nil {
		fmt.Fprintln(w)
	}

	// The program is read before anything is replaced: it may be the
	// installed one itself.
	program, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	dir := filepath.Dir(dst)
	if err := openDir(dir); err != nil {
		return err
	}
	if err := putOsquery(ctx, w, filepath.Join(dir, "osqueryd"), want.skip); err != nil {
		return err
	}
	if err := putInPlace(ctx, program); err != nil {
		return err
	}
	// From here on this is the installed whitehat, for all that asks.
	selfExe = func() (string, error) { return dst, nil }
	fmt.Fprintln(w, "  whitehat   installed")
	if d := adminDir(); d != "" {
		if err := adminEnsure(d); err != nil {
			fmt.Fprintf(w, "  %s NOT made safe: %v\n", d, err)
		}
	}
	short := "sudo " + dst
	switch why := putLink(dst); {
	case why == "":
		fmt.Fprintln(w, "  command    \"whitehat\" works in every terminal now")
		short = "sudo whitehat"
	default:
		fmt.Fprintf(w, "  command    not added to %s (%s); its whole path works: %s\n", filepath.Dir(binLink), why, dst)
	}
	switch name, err := putMenu(dst); {
	case err != nil:
		fmt.Fprintf(w, "  menu       entry NOT added (%v)\n", err)
	case name != "":
		fmt.Fprintln(w, "  menu       entry added ("+name+")")
	}
	if d := adminDir(); d != "" {
		safefile.WriteThrough(extrasMark(), []byte(Version+"\n"), 0o644)
	}

	runs := false
	now := time.Now().UTC()
	switch choice.Start {
	case setup.Add:
		fmt.Fprintln(w, "\nHaving whitehat start with this computer ...")
		if err := registerTasks(ctx, w, want.env, want.model, who.Name, now); err != nil {
			fmt.Fprintf(w, "\nThat did not work: %v\nwhitehat itself is installed. To try again: %s tasks -register\n", err, short)
		} else {
			runs = true
		}
	case setup.Remove:
		if err := removeTasks(ctx, w); err != nil {
			fmt.Fprintln(w, "\nThat did not work:", err)
		}
	}
	// The notice at sign-in is a thing of whitehat's that starts by itself,
	// so it is there only where whitehat starts with the computer.
	if !runs && (choice.Start == setup.Remove || before.Start != setup.StartsPowerOn && before.Start != setup.StartsSignIn) {
		removeNotice()
	} else {
		switch when, err := putNotice(dst); {
		case err != nil:
			fmt.Fprintf(w, "  notice     NOT set up (%v)\n", err)
		case when != "":
			fmt.Fprintln(w, "  notice     says how things stand "+when)
		}
	}
	if answer := map[setup.Do]string{setup.Add: "yes", setup.Remove: "no"}[choice.Updates]; answer != "" {
		fmt.Fprintln(w)
		if err := setAuto(ctx, want.folder(ctx, who), answer, now); err != nil {
			fmt.Fprintf(w, "That did not work: %v\nwhitehat itself is installed. To try again: %s update -auto %s\n", err, short, answer)
		}
	}
	if answer := map[setup.Do]string{setup.Add: "yes", setup.Remove: "no"}[choice.Alone]; answer != "" {
		fmt.Fprintln(w)
		if err := setRecommended(want.folder(ctx, who), answer); err != nil {
			fmt.Fprintf(w, "That did not work: %v\nwhitehat itself is installed. To try again: %s alone -recommended %s\n", err, short, answer)
		}
	}
	if !runs && before.Start == setup.StartsNot {
		fmt.Fprintln(w, "\nNothing of whitehat starts by itself. To change that: "+short+" tasks -register")
	}
	fmt.Fprintf(w, `
To open whitehat: %s
The first time, it makes your environment folder ("whitehat" in your home
folder) with a CHARTER.md already filled in for this computer.
To check the setup: %s doctor
To remove: %s install -remove
`, openWith(dst), strings.TrimPrefix(short, "sudo "), short)
	return nil
}

// before looks at what is there, for the questions.
func (i installing) before(ctx context.Context, who account) setup.Present {
	p := setup.Present{Bare: true}
	if _, err := os.Lstat(installPath()); err == nil {
		p.Installed = true
	}
	tasks, err := listTasks(ctx)
	if err != nil {
		p.Updates, p.Alone = setup.UpdatesUnknown, setup.AloneUnknown
		return p
	}
	for _, t := range tasks {
		if t.Name != health.WatchTask {
			continue
		}
		switch {
		case strings.EqualFold(t.State, "Disabled"):
			p.Start = setup.StartsOff
		case t.FromStart():
			p.Start = setup.StartsPowerOn
		default:
			p.Start = setup.StartsSignIn
		}
	}
	env := i.folder(ctx, who)
	p.Updates, p.Alone = setup.UpdatesIn(env), setup.AloneIn(env)
	return p
}

// setRecommended is the owner's answer to the question about the safe
// things, as "whitehat alone -recommended" writes it.
func setRecommended(dir, answer string) error {
	if dir == "" {
		return errors.New("no environment was found. To make yours: whitehat init")
	}
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil {
		return err
	}
	return setOwn(dir, c, answer, "")
}

// folder is the environment folder whose charter counts: the one that was
// named, the one whitehat looks after now, else the person's own.
func (i installing) folder(ctx context.Context, who account) string {
	if i.env != "" {
		return i.env
	}
	if tasks, err := listTasks(ctx); err == nil {
		if env, _, _ := health.Set(tasks, installPath()); env != "" {
			return env
		}
	}
	return filepath.Join(who.Home, "whitehat")
}

// placeFor says why whitehat cannot be installed in dir: somebody other than
// root could put another program in its place there, which root would then
// start. What is not there yet is made later, by root.
func placeFor(dir string) error {
	up := []string{dir}
	for d := filepath.Dir(dir); d != up[0]; d = filepath.Dir(d) {
		up = append([]string{d}, up...)
	}
	for _, d := range up {
		st, err := os.Lstat(d)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err == nil && st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("nothing was installed: %s is a link to another place, and whitehat goes into a folder of its own only where no link leads", d)
		}
		if why := placeProblem(d); why != "" {
			return fmt.Errorf("nothing was installed: %s, so somebody without root's rights could put another program in whitehat's place there, and the computer would start it as root. To put that right, and then install again:\n  sudo chown root %s && sudo chmod go-w %[2]s", why, d)
		}
	}
	return nil
}

// openDir makes whitehat's folder: only root changes it, and everybody may
// start what is in it, whatever sudo was told about new files.
func openDir(dir string) error {
	if err := adminEnsure(dir); err != nil {
		return err
	}
	return os.Chmod(dir, 0o755)
}

// putOsquery puts osquery's program at dst, unless the same version is there.
func putOsquery(ctx context.Context, w io.Writer, dst string, skip bool) error {
	had := hasOsquery(ctx, dst)
	switch {
	case had == setup.OsqueryVersion:
		fmt.Fprintln(w, "  osquery    "+had+" is there already")
		return nil
	case skip:
		fmt.Fprintln(w, "  osquery    skipped (-skip-osquery)")
		return nil
	}
	fmt.Fprintf(w, "  osquery    downloading %s ...\n", setup.OsqueryVersion)
	archive, err := fetchOsquery(ctx)
	if err == nil {
		err = unpackOsquery(dst, archive)
	}
	switch {
	case err == nil:
		relabel(dst)
		fmt.Fprintln(w, "  osquery    installed; its SHA-256 is the one whitehat expects")
	case had != "":
		fmt.Fprintf(w, "  osquery    NOT updated (%v); %s, which is there, was kept\n", err, had)
	default:
		return fmt.Errorf("osquery, which whitehat reads this computer with: %w. To install without it: -skip-osquery", err)
	}
	return nil
}

// unpackOsquery puts the program of the download at dst: beside it first, in
// a folder only root can change, and then in its place at once.
func unpackOsquery(dst string, archive []byte) error {
	tmp := dst + ".new"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // gone already when all went well
	if err = setup.OsquerydTo(f, archive); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o755)
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// putLink makes the command "whitehat" for every terminal, and says why it
// did not.
func putLink(dst string) string {
	if why := linkProblem(filepath.Dir(binLink)); why != "" {
		return why
	}
	switch to, err := os.Readlink(binLink); {
	case err == nil && to == dst:
		return ""
	case err == nil || !errors.Is(err, os.ErrNotExist):
		return "another whitehat is there"
	}
	if err := os.Symlink(dst, binLink); err != nil {
		return err.Error()
	}
	return ""
}

// putMenu makes the entry a person opens whitehat with, and returns what it is
// called, or "" where this computer has no menu.
func putMenu(exe string) (string, error) {
	if thisOS == "darwin" {
		return "Tenkai whitehat, in Applications", putMacApp(exe)
	}
	if _, err := os.Stat(filepath.Dir(menuFile)); err != nil {
		return "", nil // a computer without a desktop
	}
	return "Tenkai whitehat", safefile.WriteThrough(menuFile, []byte(`[Desktop Entry]
Type=Application
Name=Tenkai whitehat
Comment=Looks after the security of this computer
Exec=`+exe+` ui
Icon=security-high
Terminal=true
Categories=System;Security;
`), 0o644)
}

// putMacApp makes a small app that opens whitehat's page from a Terminal
// window, where it can be stopped too.
func putMacApp(exe string) error {
	start := filepath.Join(filepath.Dir(exe), "Tenkai whitehat.command")
	files := []struct {
		path, text string
		perm       os.FileMode
	}{
		{start, "#!/bin/sh\nexec " + exe + " ui\n", 0o755},
		{filepath.Join(macApp, "Contents", "MacOS", "whitehat"), "#!/bin/sh\nexec /usr/bin/open -a Terminal '" + start + "'\n", 0o755},
		{filepath.Join(macApp, "Contents", "Info.plist"), `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>whitehat.open</string>
	<key>CFBundleName</key>
	<string>Tenkai whitehat</string>
	<key>CFBundleExecutable</key>
	<string>whitehat</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>1</string>
</dict>
</plist>
`, 0o644},
	}
	for _, f := range files {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			return err
		}
		if err := safefile.WriteThrough(f.path, []byte(f.text), f.perm); err != nil {
			return err
		}
	}
	return nil
}

func openWith(exe string) string {
	if thisOS == "darwin" {
		return "\"Tenkai whitehat\" in Applications (drag it to the Dock to keep it there), or in a terminal: " + exe + " ui"
	}
	if _, err := os.Stat(menuFile); err != nil {
		return exe + " ui"
	}
	return "\"Tenkai whitehat\" in the menu (right-click it there to pin it), or in a terminal: " + exe + " ui"
}

// uninstall takes away what install put there.
func uninstall(ctx context.Context, w io.Writer) error {
	// What would start it goes first: a job must not be left with no program.
	if err := removeJobs(ctx, w); err != nil && !errors.Is(err, startup.ErrNone) {
		return err
	}
	dst := installPath()
	if to, err := os.Readlink(binLink); err == nil && to == dst {
		os.Remove(binLink)
	}
	if thisOS == "darwin" {
		for _, f := range []string{filepath.Join("Contents", "MacOS", "whitehat"), filepath.Join("Contents", "Info.plist"), filepath.Join("Contents", "MacOS"), "Contents", ""} {
			os.Remove(filepath.Join(macApp, f))
		}
		os.Remove(filepath.Join(filepath.Dir(dst), "Tenkai whitehat.command"))
	} else {
		os.Remove(menuFile)
	}
	removeNotice()
	if d := adminDir(); d != "" {
		os.Remove(extrasMark())
	}
	for _, f := range []string{dst, filepath.Join(filepath.Dir(dst), "osqueryd")} {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	os.Remove(filepath.Dir(dst)) // only when nothing else is in it
	fmt.Fprintln(w, "whitehat was removed from this computer. A page of it that is still open closes by itself within a minute. Your environment folders and the downloaded threat data were left alone.")
	return nil
}
