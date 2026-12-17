package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/seal"
	"whitehat/internal/selfcheck"
	"whitehat/internal/testutil"
)

// What a second review of the update code found: sequences in which the way
// back, the note or the owner was lost, and checks no test would have missed.

// A try at a later release that installs nothing leaves the last update as it
// was: its way back, and that its version does not work.
func TestFailedTryKeepsTheLastUpdate(t *testing.T) {
	ctx := context.Background()
	pc, _ := after04(t, upDone)
	pc.publish("0.6.0")
	setup := selfcheck.Base + "v0.6.0/" + selfcheck.SetupName("0.6.0")
	b := pc.page[setup]
	delete(pc.page, setup)
	hourly(ctx, pc.env, "alone", noon)
	if n := loadUpdate(); n.State != upDone || n.To != "0.5.0" || n.Try.To != "0.6.0" || n.Try.Tries != 1 {
		t.Fatalf("%+v", n)
	}
	// So does one whose setup program replaced nothing.
	pc.page[setup] = b
	pc.fails["setup 0.6.0"] = true
	hourly(ctx, pc.env, "alone", noon.Add(7*time.Hour))
	n := loadUpdate()
	if n.State != upDone || n.Try.Tries != 2 || pc.installed() != "0.5.0" {
		t.Fatalf("%+v", n)
	}
	// And one that was cut short before it replaced anything.
	before := n
	before.Before = nil
	pc.note(updateNote{From: "0.5.0", To: "0.6.0", At: noon, State: upInstalling, Try: n.Try, Before: &before})
	hourly(ctx, pc.env, "off", noon.Add(8*time.Hour))
	if n = loadUpdate(); n.State != upDone || n.To != "0.5.0" || n.Try.Tries != 3 {
		t.Fatalf("%+v", n)
	}
	if !strings.Contains(updateTrouble(n, noon.Add(9*time.Hour)), "0.6.0") {
		t.Errorf("three tries, and the owner hears nothing: %q", updateTrouble(n, noon))
	}
	if err := undoUpdate(ctx, pc.env, n); err != nil || pc.installed() != "0.4.0" {
		t.Errorf("the last update cannot be taken back: %v", err)
	}

	// 0.5.0 does not work, and 0.4.0 could not be put back.
	pc, n = after04(t, upStuck)
	n.Why, n.Back, n.Since = "it did not pass the drill", "a file was in use", time.Now().UTC()
	pc.note(n)
	pc.publish("0.6.0")
	delete(pc.page, setup)
	hourly(ctx, pc.env, "alone", noon)
	if got := updateTrouble(loadUpdate(), noon); !strings.Contains(got, "could not be put back") {
		t.Errorf("a version that does not work is not said any more: %q", got)
	}
	n = loadUpdate()
	n.Since = time.Now().Add(-agent.ReachRetry).UTC()
	pc.note(n)
	if !hourly(ctx, pc.env, "alone", noon.Add(7*time.Hour)) || pc.installed() != "0.4.0" {
		t.Errorf("taking it back is not tried any more: %+v", loadUpdate())
	}
}

// The release after one that could not be taken back does not work either: the
// computer is then on the first of the two, which still does not work.
func TestTakenBackToOneThatDoesNotWork(t *testing.T) {
	ctx := context.Background()
	pc, n := after04(t, upStuck)
	n.Why, n.Back, n.Since = "it did not pass the drill", "a file was in use", time.Now().UTC()
	pc.note(n)
	pc.publish("0.6.0")
	pc.fails["0.6.0 drill"] = true
	hourly(ctx, pc.env, "alone", noon)
	if pc.installed() != "0.5.0" {
		t.Fatalf("%v", pc.ran)
	}
	n = loadUpdate()
	if got := updateTrouble(n, noon); !strings.Contains(got, "could not be put back") || !strings.Contains(got, "0.6.0") {
		t.Errorf("%q", got)
	}
	n.Before.Since = time.Now().Add(-agent.ReachRetry).UTC()
	pc.note(n)
	if !hourly(ctx, pc.env, "alone", noon.Add(7*time.Hour)) || pc.installed() != "0.4.0" {
		t.Errorf("%v, %+v", pc.ran, loadUpdate())
	}
	if n = loadUpdate(); !slices.Contains(n.Never, "0.5.0") || !slices.Contains(n.Never, "0.6.0") {
		t.Errorf("what was taken back is forgotten: %v", n.Never)
	}
}

// The whole commands, on a computer whose new version cannot read the charter:
// an update cut short there must still come to its end.
func TestCutShortWithAnUnreadableCharter(t *testing.T) {
	ctx := context.Background()
	for name, run := range map[string]func(env string) error{
		"the hourly task": func(env string) error { return cmdRemediate(ctx, []string{"-auto", "-apply", "-env", env}) },
		"by hand":         func(env string) error { return cmdUpdate(ctx, []string{"-apply", "-env", env}) },
		"taken back":      func(env string) error { return cmdUpdate(ctx, []string{"-undo", "-env", env}) },
	} {
		t.Run(name, func(t *testing.T) {
			pc, _ := after04(t, upChecking)
			os.WriteFile(filepath.Join(pc.env, "CHARTER.md"), []byte("this version cannot read it"), 0o640)
			pc.fails["0.5.0 charter"] = true
			err := run(pc.env)
			if pc.installed() != "0.4.0" || loadUpdate().State != upUndone {
				t.Errorf("%v, %v, %+v", err, pc.ran, loadUpdate())
			}
		})
	}
	// Nothing is under way: a new version needs the charter.
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	os.WriteFile(filepath.Join(pc.env, "CHARTER.md"), []byte("no charter"), 0o640)
	if err := cmdUpdate(ctx, []string{"-apply", "-env", pc.env}); err == nil || len(pc.ran) > 0 {
		t.Errorf("%v, ran %v", err, pc.ran)
	}
	// What the version before could not do either is not held against it.
	pc.fails["0.5.0 charter"] = true
	if _, err := installRelease(ctx, pc.env, "0.5.0", updateNote{}, true, noon); err != nil || loadUpdate().Charter || pc.installed() != "0.5.0" {
		t.Errorf("%v, %+v", err, loadUpdate())
	}
}

// The check of a new version asks it for the charter: one that takes the seal
// for broken has to say so with its exit code.
func TestCharterSaysThatTheSealIsBroken(t *testing.T) {
	pins := seal.PinDir
	seal.PinDir = t.TempDir()
	defer func() { seal.PinDir = pins }()
	env := t.TempDir()
	path := filepath.Join(env, "CHARTER.md")
	text, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, text, 0o600)
	if _, err := seal.Make(env, "a long enough passphrase", false, noon); err != nil {
		t.Fatal(err)
	}
	if err := cmdCharter([]string{"-env", env}); err != nil {
		t.Fatalf("sealed: %v", err)
	}
	// Changed, and the copy of what was sealed is gone.
	os.WriteFile(path, append(text, '\n'), 0o600)
	copies, _ := filepath.Glob(filepath.Join(env, "*", seal.CopyName))
	if len(copies) != 1 {
		t.Fatalf("the sealed copy: %v", copies)
	}
	os.Remove(copies[0])
	if err := cmdCharter([]string{"-env", env}); err == nil {
		t.Error("a broken seal passes")
	}
}

// The computer went to sleep or down while the setup program ran, after it had
// put the new program there: that says nothing about the release.
func TestSetupEndedFromOutside(t *testing.T) {
	ctx := context.Background()
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	inner := runProgram
	ends := 1
	runProgram = func(c context.Context, path string, args ...string) (string, error) {
		out, err := inner(c, path, args...)
		if strings.Contains(path, "update-0.5.0") && ends > 0 {
			ends--
			return out, errors.New("exit status 1")
		}
		return out, err
	}
	if !hourly(ctx, pc.env, "alone", noon) {
		t.Error("the run goes on as if nothing had changed")
	}
	if n := loadUpdate(); n.State != upInstalling || pc.installed() != "0.5.0" || len(n.Never) > 0 || len(pc.told) > 0 {
		t.Fatalf("told %v, %+v", pc.told, n)
	}
	pc.restart()
	n := loadUpdate()
	n.Since = time.Now().Add(-setupLimit).UTC()
	pc.note(n)
	if !hourly(ctx, pc.env, "alone", noon.Add(time.Hour)) || loadUpdate().State != upDone {
		t.Errorf("%+v", loadUpdate())
	}
}

// A program of the account can have the copy of the note open, and not the
// note itself.
func TestTheNoteAndItsCopy(t *testing.T) {
	ctx := context.Background()
	pc, n := after04(t, upDone)
	copied := filepath.Join(adminDir(), updateFile)
	if !reflect.DeepEqual(loadUpdate(), must(loadNote())) {
		t.Errorf("the copy is another one: %+v", loadUpdate())
	}
	// Nothing goes by the copy.
	os.WriteFile(copied, []byte(`{"from":"0.1.0","to":"0.5.0","state":"stuck"}`), 0o640)
	pc.newest = "0.5.0"
	hourly(ctx, pc.env, "alone", noon)
	if len(pc.ran) > 0 || !reflect.DeepEqual(loadUpdate(), must(loadNote())) {
		t.Errorf("ran %v, %+v", pc.ran, loadUpdate())
	}
	// A copy that cannot be written stops nothing.
	os.Remove(copied)
	os.MkdirAll(filepath.Join(copied, "x"), 0o750)
	if err := saveUpdate(n); err != nil {
		t.Error(err)
	}
	if got := updateTrouble(loadUpdate(), noon); !strings.Contains(got, "cannot be read") {
		t.Errorf("%q", got)
	}
	os.RemoveAll(copied)

	// A note that cannot be used is not "no update yet".
	own := filepath.Join(adminDir(), updateFolder, noteFile)
	for name, spoil := range map[string]func(){
		"not a note":                func() { os.WriteFile(own, []byte("{"), 0o640) },
		"a path for a version":      func() { os.WriteFile(own, []byte(`{"from":"..\\..\\x","to":"0.5.0","state":"done"}`), 0o640) },
		"one that others may write": func() { pc.note(n); pc.unsafe[noteFile] = true },
	} {
		pc.publish("0.6.0")
		spoil()
		pc.ran = nil
		hourly(ctx, pc.env, "alone", noon.Add(time.Hour))
		if err := cmdUpdate(ctx, []string{"-undo", "-env", pc.env}); err == nil || len(pc.ran) > 0 {
			t.Errorf("%s: %v, ran %v", name, err, pc.ran)
		}
		if name != "one that others may write" && !strings.Contains(updateTrouble(loadUpdate(), noon), "does not update itself") {
			t.Errorf("%s: the owner hears nothing: %+v", name, loadUpdate())
		}
	}
}

func must(n updateNote, err error) updateNote {
	if err != nil {
		panic(err)
	}
	return n
}

// The owner installs another version by hand while whitehat is at an update:
// theirs stays.
func TestAnotherVersionInstalledByHand(t *testing.T) {
	ctx := context.Background()
	byHand := func(pc *aPC) {
		os.WriteFile(pc.exe, []byte("whitehat 0.6.0"), 0o750)
		os.Chtimes(pc.exe, noon, noon)
	}
	// While the new version is tried out.
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	pc.cut = func(ran string) error {
		if ran == "0.5.0 charter" {
			byHand(pc)
			return errors.New("exit status 1")
		}
		return nil
	}
	changed, err := installRelease(ctx, pc.env, "0.5.0", updateNote{}, false, noon)
	if n := loadUpdate(); !changed || err == nil || pc.installed() != "0.6.0" || len(pc.told) > 0 || n.State != "" || len(n.Never) > 0 {
		t.Errorf("%v, told %v, %+v", err, pc.told, n)
	}
	// While it is fetched, and while a repair is.
	for _, what := range []string{"update", "repair"} {
		pc = newPC(t, "0.4.0")
		pc.publish("0.5.0")
		startedFrom.path, startedFrom.stamp = pc.exe, fileStamp(pc.exe)
		inner := selfFetch
		selfFetch = func(c context.Context, url string, limit int64) ([]byte, error) {
			if strings.HasSuffix(url, ".exe") {
				byHand(pc)
			}
			return inner(c, url, limit)
		}
		if what == "update" {
			changed, err = installRelease(ctx, pc.env, "0.5.0", updateNote{}, false, noon)
		} else {
			sums, _, _ := signedSums(ctx, "0.4.0")
			changed, err = false, selfRepair(ctx, sums)
		}
		if changed || !errors.Is(err, errReplaced) || pc.setups() > 0 || pc.installed() != "0.6.0" {
			t.Errorf("%s: %v, %v", what, err, pc.ran)
		}
	}
	// An update that was cut short, and then another version by hand.
	pc = newPC(t, "0.6.0")
	pc.note(updateNote{From: "0.4.0", To: "0.5.0", At: noon, State: upChecking, Never: []string{"0.3.9"}})
	if hourly(ctx, pc.env, "off", noon.Add(time.Hour)) || len(pc.ran) > 0 || loadUpdate().underWay() || len(loadUpdate().Never) != 1 {
		t.Errorf("%v, %+v", pc.ran, loadUpdate())
	}
}

// A whitehat that cannot find out whether there is a newer release says so
// after a week.
func TestNoListIsSaid(t *testing.T) {
	ctx := context.Background()
	pc := newPC(t, "0.4.0")
	pc.listFails = true
	for h := range 8 * 24 {
		now := noon.Add(time.Duration(h) * time.Hour)
		hourly(ctx, pc.env, "alone", now)
		if got := updateTrouble(loadUpdate(), now); (got != "") != (h > 7*24) {
			t.Fatalf("after %d hours: %q", h, got)
		}
	}
	pc.listFails = false
	hourly(ctx, pc.env, "alone", noon.Add(200*time.Hour))
	if got := updateTrouble(loadUpdate(), noon.Add(200*time.Hour)); got != "" {
		t.Errorf("it can again: %q", got)
	}
	// Nor is it said where whitehat is not to update itself.
	pc.listFails = true
	hourly(ctx, pc.env, "alone", noon.Add(210*time.Hour))
	hourly(ctx, pc.env, "off", noon.Add(211*time.Hour))
	if n := loadUpdate(); !n.NoList.IsZero() {
		t.Errorf("%+v", n)
	}
}

// A folder or a lock that whitehat cannot use keeps it from updating for good,
// so its owner hears of it; another whitehat that has the turn does not.
func TestNoTurnIsSaid(t *testing.T) {
	ctx := context.Background()
	pc, n := after04(t, upDone)
	pc.held = true
	hourly(ctx, pc.env, "alone", noon)
	if !reflect.DeepEqual(loadUpdate(), n) || updateTrouble(loadUpdate(), noon) != "" {
		t.Errorf("another one is at it: %+v", loadUpdate())
	}
	pc.held = false
	turn := takeTurn
	takeTurn = func() (func(), error) { return nil, errors.New("the folder is a link") }
	hourly(ctx, pc.env, "alone", noon)
	if got := updateTrouble(loadUpdate(), noon); !strings.Contains(got, "the folder is a link") {
		t.Errorf("%q", got)
	}
	// It can again, and the note was never lost.
	takeTurn = turn
	hourly(ctx, pc.env, "off", noon)
	if got := loadUpdate(); !reflect.DeepEqual(got, must(loadNote())) || got.State != upDone {
		t.Errorf("%+v", got)
	}
}

// What a run that was ended left in the folder goes with the next update.
func TestLeftOverSetupPrograms(t *testing.T) {
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	dir, _ := updateDir()
	for _, f := range []string{"update-0.3.0.exe", "repair-0.4.0.exe", previousSetup("0.2.0")} {
		os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o750)
	}
	hourly(context.Background(), pc.env, "alone", noon)
	left, _ := filepath.Glob(filepath.Join(dir, "*.exe"))
	if len(left) != 1 || filepath.Base(left[0]) != previousSetup("0.4.0") {
		t.Errorf("left: %v", left)
	}
}

// The checks just before and just after the setup program runs.
func TestWhatRunsIsWhatWasSigned(t *testing.T) {
	ctx := context.Background()
	// The file in the folder is changed after it was fetched.
	pc := newPC(t, "0.4.0")
	path, err := keepSetup([]byte("setup 0.5.0"), shaOf([]byte("setup 0.5.0")), "update-0.5.0.exe")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte("setup evil"), 0o750)
	if err := runSetup(ctx, path, shaOf([]byte("setup 0.5.0"))); err == nil || len(pc.ran) > 0 {
		t.Errorf("%v, ran %v", err, pc.ran)
	}
	// The setup program puts another file there than the one the list names.
	pc = newPC(t, "0.4.0")
	pc.publish("0.5.0")
	inner := runProgram
	runProgram = func(c context.Context, path string, args ...string) (string, error) {
		out, err := inner(c, path, args...)
		if strings.Contains(path, "update-0.5.0") {
			os.WriteFile(pc.exe, []byte("whitehat 0.5.0\n"), 0o750)
		}
		return out, err
	}
	hourly(ctx, pc.env, "alone", noon)
	if pc.installed() != "0.4.0" || !strings.Contains(loadUpdate().Why, "not the one its owner signed") {
		t.Errorf("%v, %+v", pc.ran, loadUpdate())
	}
}

// An update that cannot be noted is not begun: a run cut short in it would be
// forgotten.
func TestNothingIsInstalledWithoutANote(t *testing.T) {
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	dir, _ := updateDir()
	os.MkdirAll(filepath.Join(dir, noteFile, "x"), 0o750) // nothing can be written there
	if changed, err := installRelease(context.Background(), pc.env, "0.5.0", updateNote{}, true, noon); changed || err == nil || pc.setups() > 0 {
		t.Errorf("%v, ran %v", err, pc.ran)
	}
}

// Ctrl+C while the old version is put back does not stop that.
func TestTakingBackIsNotStopped(t *testing.T) {
	pc, n := after04(t, upChecking)
	ctx, stop := context.WithCancel(context.Background())
	inner := runProgram
	runProgram = func(c context.Context, path string, args ...string) (string, error) {
		stop()
		if c.Err() != nil {
			return "", c.Err()
		}
		return inner(c, path, args...)
	}
	takeBack(ctx, pc.env, n, "it did not pass the drill")
	if pc.installed() != "0.4.0" || loadUpdate().State != upUndone {
		t.Errorf("%+v", loadUpdate())
	}
}

// By hand, too, nothing is begun while a setup program may still be running or
// an update has not ended.
func TestByHandDuringAnUpdate(t *testing.T) {
	ctx := context.Background()
	pc, n := after04(t, upInstalling)
	n.Since = time.Now().UTC()
	pc.note(n)
	for _, what := range []string{"-apply", "-undo"} {
		if err := cmdUpdate(ctx, []string{what, "-env", pc.env}); err == nil || len(pc.ran) > 0 {
			t.Errorf("%s: %v, ran %v", what, err, pc.ran)
		}
	}
	os.WriteFile(pc.exe, []byte("whitehat changed"), 0o750)
	if err := cmdSelfcheck(ctx, []string{"-repair", "-env", pc.env}); err == nil || !strings.Contains(err.Error(), "has not ended") || len(pc.ran) > 0 {
		t.Errorf("%v, ran %v", err, pc.ran)
	}
}
