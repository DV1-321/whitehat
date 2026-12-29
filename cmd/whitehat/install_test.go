package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"whitehat/internal/health"
	"whitehat/internal/hostname"
	"whitehat/internal/setup"
	"whitehat/internal/startup"
)

// installTrial is a Linux computer on which a test installs whitehat.
type installTrial struct {
	*registerTrial
	top       string // where /opt, /usr and /Applications are
	downloads int
	noNet     bool
	had       string // the osquery that is there
	plan      startup.Plan
	removed   int
}

func newInstallTrial(t *testing.T) *installTrial {
	t.Helper()
	top, err := filepath.EvalSymlinks(t.TempDir()) // on a Mac, /var is a link
	if err != nil {
		t.Fatal(err)
	}
	i := &installTrial{registerTrial: newRegisterTrial(t), top: top}
	i.exe = filepath.Join(i.top, "opt", "whitehat", "whitehat")
	if runtime.GOOS == "windows" {
		i.exe += ".exe" // else no task could start it there
	}
	oEl, oF, oJ, oRm, oW, oS, oP, oIP, oD, oE := elevated, forWhom, registerJobs, removeJobs, watchWord, selfExe, putInPlace, installPath, adminDir, adminEnsure
	oB, oM, oA, oFO, oH, oL, oPl := binLink, menuFile, macApp, fetchOsquery, hasOsquery, linkProblem, placeProblem
	oNA, oNS := noticeAgent, noticeStart
	t.Cleanup(func() {
		elevated, forWhom, registerJobs, removeJobs, watchWord, selfExe, putInPlace, installPath, adminDir, adminEnsure = oEl, oF, oJ, oRm, oW, oS, oP, oIP, oD, oE
		binLink, menuFile, macApp, fetchOsquery, hasOsquery, linkProblem, placeProblem = oB, oM, oA, oFO, oH, oL, oPl
		noticeAgent, noticeStart = oNA, oNS
	})
	thisOS, watchWord = "linux", 0
	elevated = func() bool { return true }
	forWhom = func(string) (account, error) { return account{"pat", i.home}, nil }
	registerJobs = func(_ context.Context, _ io.Writer, p startup.Plan) error {
		i.plan, i.tasks = p, []health.Task{
			{Name: health.WatchTask, State: "Running", Program: p.Exe, Arguments: startup.Line([]string{"watch", "-env", p.Env}), Logon: "S4U", Boot: true},
			{Name: health.AloneTask, State: "Ready", Program: p.Exe, Arguments: startup.Line([]string{"remediate", "-apply", "-auto", "-env", p.Env}), Logon: "S4U", Boot: true},
		}
		return nil
	}
	removeJobs = func(context.Context, io.Writer) error { i.removed++; i.tasks = nil; return nil }
	i.put(filepath.Join(i.top, "download", "whitehat"), "the new whitehat")
	installPath = func() string { return i.exe }
	putInPlace = func(_ context.Context, b []byte) error { return os.WriteFile(i.exe, b, 0o755) }
	adminDir = func() string { return filepath.Join(i.top, "var", "lib", "whitehat") }
	adminEnsure = func(d string) error { return os.MkdirAll(d, 0o755) }
	binLink = filepath.Join(i.top, "usr", "local", "bin", "whitehat")
	menuFile = filepath.Join(i.top, "usr", "share", "applications", "whitehat.desktop")
	macApp = filepath.Join(i.top, "Applications", "Tenkai whitehat.app")
	noticeAgent = filepath.Join(i.top, "Library", "LaunchAgents", "whitehat.notice.plist")
	noticeStart = filepath.Join(i.top, "etc", "xdg", "autostart", "whitehat-notice.desktop")
	for _, d := range []string{filepath.Dir(binLink), filepath.Dir(menuFile), filepath.Dir(noticeAgent), filepath.Dir(noticeStart)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	linkProblem = func(string) string { return "" }
	placeProblem = func(string) string { return "" }
	hasOsquery = func(context.Context, string) string { return i.had }
	fetchOsquery = func(context.Context) ([]byte, error) {
		i.downloads++
		if i.noNet {
			return nil, errors.New("no network")
		}
		return tarOf(t, map[string]string{"opt/osquery/bin/osqueryd": "the new osquery"}), nil
	}
	return i
}

func (i *installTrial) put(path, text string) {
	i.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		i.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		i.t.Fatal(err)
	}
}

func (i *installTrial) holds(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

// install runs one; answers is what is typed, and "-" means nobody is there.
func (i *installTrial) install(answers string, want installing) (string, error) {
	i.t.Helper()
	download := filepath.Join(i.top, "download", "whitehat")
	selfExe = func() (string, error) { return download, nil }
	var out bytes.Buffer
	var in *bufio.Reader
	if answers != "-" {
		in = bufio.NewReader(strings.NewReader(answers))
	}
	err := install(context.Background(), &out, in, want)
	return out.String(), err
}

// tarOf makes a download as osquery publishes them.
func tarOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for name, text := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(text))}); err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(text))
	}
	w.Close()
	z.Close()
	return b.Bytes()
}

func TestInstall(t *testing.T) {
	if hostname.Own() == "" {
		t.Skip("this computer has no name")
	}
	i := newInstallTrial(t)
	osqueryd := filepath.Join(filepath.Dir(i.exe), "osqueryd")

	// Somebody new answers the three questions with Enter.
	out, err := i.install("\n\n\n", installing{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	env := i.plan.Env
	if i.holds(i.exe) != "the new whitehat" || i.holds(osqueryd) != "the new osquery" || i.plan.User != "pat" || setup.UpdatesIn(env) != setup.UpdatesOn || setup.AloneIn(env) != setup.AloneOn {
		t.Errorf("%+v, updates %v, alone %v\n%s", i.plan, setup.UpdatesIn(env), setup.AloneIn(env), out)
	}
	if strings.Contains(out, "For now it cannot") || strings.Contains(out, "did not work") || !strings.Contains(out, "Tenkai whitehat") {
		t.Errorf("%s", out)
	}
	if s := i.holds(menuFile); !strings.Contains(s, "Exec="+i.exe+" ui\n") {
		t.Errorf("the menu: %s", s)
	}
	if s := i.holds(noticeStart); !strings.Contains(s, "Exec="+i.exe+" notice -after 30s\n") || !strings.Contains(out, "notice     says how things stand") {
		t.Errorf("the notice at sign-in: %s\n%s", s, out)
	}
	if s := i.holds(extrasMark()); s != Version+"\n" {
		t.Errorf("the version of the extras: %q", s)
	}
	if to, err := os.Readlink(binLink); err == nil && to != i.exe {
		t.Errorf("the command is %s", to)
	} else if err != nil && !strings.Contains(out, "its whole path works") {
		t.Errorf("no command, and not a word of it: %s", out)
	}

	// Again with nobody to ask: nothing is downloaded twice, and the answers
	// stay as they were.
	i.had, i.plan = setup.OsqueryVersion, startup.Plan{}
	if out, err = i.install("-", installing{}); err != nil || i.downloads != 1 || i.removed != 0 || i.plan.Exe != "" || setup.UpdatesIn(env) != setup.UpdatesOn {
		t.Errorf("%v, %d downloads, %d removed, %+v\n%s", err, i.downloads, i.removed, i.plan, out)
	}
	// An older osquery stays when the new one cannot be had.
	i.had, i.noNet = "5.0.1", true
	if out, err = i.install("-", installing{}); err != nil || !strings.Contains(out, "NOT updated (no network)") || i.holds(osqueryd) != "the new osquery" {
		t.Errorf("%v\n%s", err, out)
	}
	// It stays up to date no longer, and then starts no longer either: with
	// that, the question about updates has no sense.
	if out, err = i.install("\nn\nn\n", installing{}); err != nil || i.removed != 0 || setup.UpdatesIn(env) != setup.UpdatesOff || setup.AloneIn(env) != setup.AloneOff {
		t.Errorf("%v, %d removed, updates %v, alone %v\n%s", err, i.removed, setup.UpdatesIn(env), setup.AloneIn(env), out)
	}
	if out, err = i.install("n\n", installing{}); err != nil || i.removed != 1 || setup.UpdatesIn(env) != setup.UpdatesOff {
		t.Errorf("%v, %d removed, updates %v\n%s", err, i.removed, setup.UpdatesIn(env), out)
	}
	// Answered beforehand.
	i.noNet = false
	if out, err = i.install("-", installing{said: setup.Switches{Startup: "yes", Updates: "yes", Alone: "yes"}, env: env}); err != nil || i.plan.Env != env || setup.UpdatesIn(env) != setup.UpdatesOn || setup.AloneIn(env) != setup.AloneOn {
		t.Errorf("%v, %+v, alone %v\n%s", err, i.plan, setup.AloneIn(env), out)
	}

	var said bytes.Buffer
	if err := uninstall(context.Background(), &said); err != nil || i.removed != 2 {
		t.Errorf("%v, %d removed", err, i.removed)
	}
	for _, f := range []string{i.exe, osqueryd, filepath.Dir(i.exe), binLink, menuFile, noticeStart, extrasMark()} {
		if _, err := os.Lstat(f); err == nil {
			t.Errorf("%s was left", f)
		}
	}
	if blankCharter(env) {
		t.Error("the environment folder went too")
	}
}

// Without osquery whitehat cannot read the computer, so an install that
// cannot have it ends before the program is put there.
func TestInstallWithoutOsquery(t *testing.T) {
	i := newInstallTrial(t)
	i.noNet = true
	if out, err := i.install("-", installing{}); err == nil || !strings.Contains(err.Error(), "-skip-osquery") || i.holds(i.exe) != "" {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err := i.install("-", installing{skip: true}); err != nil || i.holds(i.exe) == "" || !strings.Contains(out, "tasks -register") {
		t.Errorf("%v\n%s", err, out)
	}
	i.noNet = false
	fetchOsquery = func(context.Context) ([]byte, error) { return tarOf(t, map[string]string{"README": "no program"}), nil }
	if out, err := i.install("-", installing{}); err == nil {
		t.Errorf("a download without the program was taken:\n%s", out)
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(i.exe), "osqueryd*"))
	if len(left) != 0 {
		t.Errorf("left %v", left)
	}
}

// A Mac has an app that opens whitehat in a Terminal window.
func TestInstallOnAMac(t *testing.T) {
	i := newInstallTrial(t)
	thisOS = "darwin"
	// With nothing of whitehat set to start by itself there is no notice at
	// sign-in either: that would be one more thing that starts by itself.
	out, err := i.install("-", installing{skip: true})
	if err != nil || !strings.Contains(out, "in Applications") {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Lstat(noticeAgent); err == nil || strings.Contains(out, "notice     says") {
		t.Errorf("a notice at sign-in without whitehat starting with the computer:\n%s", out)
	}
	if out, err = i.install("-", installing{skip: true, said: setup.Switches{Startup: "yes"}}); err != nil || !strings.Contains(out, "notice     says how things stand") {
		t.Fatalf("%v\n%s", err, out)
	}
	start := filepath.Join(filepath.Dir(i.exe), "Tenkai whitehat.command")
	if s := i.holds(start); !strings.Contains(s, "exec "+i.exe+" ui") {
		t.Errorf("%s", s)
	}
	if s := i.holds(filepath.Join(macApp, "Contents", "MacOS", "whitehat")); !strings.Contains(s, "'"+start+"'") {
		t.Errorf("%s", s)
	}
	if i.holds(filepath.Join(macApp, "Contents", "Info.plist")) == "" {
		t.Error("no Info.plist")
	}
	if s := i.holds(noticeAgent); !strings.Contains(s, "<string>"+i.exe+"</string>") || !strings.Contains(s, "<string>notice</string>") || !strings.Contains(s, "Aqua") {
		t.Errorf("the notice at sign-in: %s", s)
	}
	// Installed again as it is, the notice stays; with the start taken
	// away, it goes.
	if _, err := i.install("-", installing{skip: true}); err != nil || i.holds(noticeAgent) == "" {
		t.Errorf("the notice after installing again: %v", err)
	}
	if out, err := i.install("-", installing{skip: true, said: setup.Switches{Startup: "no"}}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Lstat(noticeAgent); err == nil {
		t.Error("the notice at sign-in stayed with -startup no")
	}
	if _, err := i.install("-", installing{skip: true, said: setup.Switches{Startup: "yes"}}); err != nil {
		t.Fatal(err)
	}
	if err := uninstall(context.Background(), io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{macApp, start, filepath.Dir(i.exe), noticeAgent} {
		if _, err := os.Lstat(f); err == nil {
			t.Errorf("%s was left", f)
		}
	}
}

// Another program's command of the same name is not touched.
func TestInstallLeavesAnothersCommand(t *testing.T) {
	i := newInstallTrial(t)
	i.put(binLink, "somebody else's")
	if out, err := i.install("-", installing{skip: true}); err != nil || !strings.Contains(out, "another whitehat is there") {
		t.Errorf("%v\n%s", err, out)
	}
	if err := uninstall(context.Background(), io.Discard); err != nil || i.holds(binLink) != "somebody else's" {
		t.Errorf("%v, %q", err, i.holds(binLink))
	}
	os.Remove(binLink)
	linkProblem = func(string) string { return "everybody can change it" }
	if out, err := i.install("-", installing{skip: true}); err != nil || !strings.Contains(out, "everybody can change it") {
		t.Errorf("%v\n%s", err, out)
	}
}

// Where everybody may write to the folder whitehat's own would lie in,
// anybody could put another program in its place: nothing is installed, and
// the person is told what puts that right.
func TestInstallWhereAnybodyWrites(t *testing.T) {
	i := newInstallTrial(t)
	opt := filepath.Dir(filepath.Dir(i.exe))
	if err := os.MkdirAll(opt, 0o755); err != nil {
		t.Fatal(err)
	}
	placeProblem = func(d string) string {
		if strings.HasPrefix(d, opt) {
			return d + " is writable by group or others"
		}
		return ""
	}
	if out, err := i.install("\n\n", installing{}); err == nil || !strings.Contains(err.Error(), "sudo chown root "+opt+" && sudo chmod go-w "+opt) || out != "" || i.downloads != 0 {
		t.Errorf("%v\n%s", err, out)
	}
	if _, err := os.Lstat(filepath.Dir(i.exe)); err == nil {
		t.Error("a folder was made all the same")
	}
}

func TestInstallIsNotForWindows(t *testing.T) {
	newInstallTrial(t)
	thisOS = "windows"
	if err := cmdInstall(context.Background(), []string{"-quiet"}); err == nil || !strings.Contains(err.Error(), "whitehat-setup") {
		t.Errorf("%v", err)
	}
	if err := cmdInstall(context.Background(), []string{"-updates", "perhaps"}); err == nil || strings.Contains(err.Error(), "whitehat-setup") {
		t.Errorf("%v", err)
	}
}
