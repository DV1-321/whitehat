package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/health"
)

// What holds for updates on Windows holds on Linux and macOS, where the
// release is a package and whitehat itself puts the program in place.
func TestUpdateOnLinuxAndMacOS(t *testing.T) {
	defer func(was string) { pcOS = was }(pcOS)
	for _, pcOS = range []string{"linux", "darwin"} {
		for name, test := range map[string]func(*testing.T){
			"installs a newer release": TestUpdateInstallsANewerSignedRelease,
			"nothing unsigned":         TestUpdateRunsNothingUnsigned,
			"never back by itself":     TestUpdateNeverGoesBackByItself,
			"taken back":               TestUpdateIsTakenBackWhenItDoesNotWork,
			"stuck":                    TestUpdateStuck,
			"setup fails":              TestUpdateSetupFails,
			"interrupted":              TestUpdateInterrupted,
			"one at a time":            TestUpdateOneAtATime,
			"stopped by the person":    TestUpdateStoppedByThePerson,
			"stuck is said":            TestUpdateStuckIsSaidAndTriedAgain,
			"left lying":               TestUpdateLeftLying,
			"asked for":                TestUpdateAskedFor,
			"by hand":                  TestUpdateFinishedOrUndoneByHand,
			"unsigned is told":         TestUnsignedIsTold,
			"its own folder":           TestUpdateUsesItsOwnFolder,
			"the way back":             TestTheWayBackIsTheNotesOwn,
			"a failed try":             TestFailedTryKeepsTheLastUpdate,
			"unreadable charter":       TestCutShortWithAnUnreadableCharter,
			"left over":                TestLeftOverSetupPrograms,
			"without a note":           TestNothingIsInstalledWithoutANote,
			"taking back":              TestTakingBackIsNotStopped,
			"a failed repair":          TestFailedRepairIsToldOnce,
			"not here":                 TestNotHere,
		} {
			t.Run(pcOS+" "+name, test)
		}
	}
}

// A run that was ended while the program was put in place is gone on with at
// once: no setup program can still be running.
func TestNoSetupGoesOnWithoutOne(t *testing.T) {
	defer func(was string) { pcOS = was }(pcOS)
	pcOS = "linux"
	pc, n := after04(t, upInstalling)
	n.Since = noon
	pc.note(n)
	if loadUpdate().setupMayRun() {
		t.Error("it waits for a setup program there is none of")
	}
	if !hourly(context.Background(), pc.env, "off", noon) || loadUpdate().State != upDone {
		t.Errorf("%+v", loadUpdate())
	}
}

// A repair puts back the program its owner signed, and only of the installed
// copy.
func TestRepairWithoutASetupProgram(t *testing.T) {
	defer func(was string) { pcOS = was }(pcOS)
	pcOS = "darwin"
	pc := newPC(t, "0.4.0")
	os.WriteFile(pc.exe, []byte("whitehat changed"), 0o750)
	selfHeal(context.Background(), pc.env, noon)
	if pc.installed() != "0.4.0" || len(pc.told) != 1 {
		t.Errorf("%s, told %v", pc.installed(), pc.told)
	}
	selfExe = func() (string, error) { return filepath.Join(pc.env, "whitehat"), nil }
	sums, _, _ := signedSums(context.Background(), "0.4.0")
	if err := selfRepair(context.Background(), sums); err == nil || !strings.Contains(err.Error(), "not the installed whitehat") {
		t.Errorf("a copy of one's own: %v", err)
	}
}

// The program is put in place as a whole, and what keeps running of whitehat
// is started again; what does not run is left alone. A task that could not be
// started again does not stop the update (on a Mac launchd may take more than
// a minute to start one): trying it out sees to the live watch.
func TestPutInPlace(t *testing.T) {
	pc := newPC(t, "0.4.0")
	dst := filepath.Join(filepath.Dir(pc.env), "opt", "whitehat")
	installPath = func() string { return dst }
	running := health.Task{Name: health.WatchTask, State: "Running", Program: "/opt/whitehat/whitehat"}
	resting := health.Task{Name: health.NewsTask, State: "Ready", Program: "/opt/whitehat/whitehat"}
	pc.tasks = []health.Task{running, resting}
	var started []string
	startTask = func(_ context.Context, name string) error { started = append(started, name); return nil }
	if err := realPutInPlace(context.Background(), []byte("whitehat 0.5.0")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "whitehat 0.5.0" {
		t.Errorf("%q", b)
	}
	if len(started) != 1 || started[0] != health.WatchTask {
		t.Errorf("started %v", started)
	}
	startTask = func(context.Context, string) error { return errors.New("no") }
	if err := realPutInPlace(context.Background(), []byte("whitehat 0.6.0")); err != nil {
		t.Errorf("a task that was not started again stopped the update: %v", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "whitehat 0.6.0" {
		t.Errorf("%q", b)
	}
	if err := restartOwn(context.Background()); err == nil || !strings.Contains(err.Error(), health.WatchTask) {
		t.Errorf("it is not said which task was not started again: %v", err)
	}
}

var realPutInPlace = putInPlace
