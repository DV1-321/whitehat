package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/feeds"
	"whitehat/internal/health"
	"whitehat/internal/notify"
	"whitehat/internal/selfcheck"
	"whitehat/internal/watch"
)

// What happens to an update that is cut short, done twice, or started by a
// person. Each case was a way for the first version of this code to end with
// the wrong whitehat installed or the owner told something untrue.

// restart is the next whitehat to start: the installed one.
func (pc *aPC) restart() { Version = pc.installed() }

// note puts a note there as an update of that time would have left it.
func (pc *aPC) note(n updateNote) {
	pc.t.Helper()
	if err := saveUpdate(n); err != nil {
		pc.t.Fatal(err)
	}
}

// after04 is a computer on 0.5.0 that came from 0.4.0, whose setup program
// was put by.
func after04(t *testing.T, state string) (*aPC, updateNote) {
	pc := newPC(t, "0.5.0")
	pc.publish("0.4.0")
	pc.newest = "0.5.0"
	old := way("0.4.0")
	if _, err := keepSetup(old, shaOf(old), previousSetup("0.4.0")); err != nil {
		t.Fatal(err)
	}
	n := updateNote{From: "0.4.0", To: "0.5.0", At: noon, State: state, Previous: shaOf(old), Charter: true}
	pc.note(n)
	return pc, n
}

func TestUpdateOneAtATime(t *testing.T) {
	ctx := context.Background()
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	pc.held = true
	if hourly(ctx, pc.env, "alone", noon) || len(pc.ran) > 0 {
		t.Errorf("two whitehats were at it: %v", pc.ran)
	}
	pc.held = false
	// The turn is held while the setup program runs and the version is tried
	// out, and given back after.
	pc.cut = func(ran string) error {
		if !pc.held {
			t.Errorf("%s ran without the turn", ran)
		}
		return nil
	}
	if !hourly(ctx, pc.env, "alone", noon) || pc.held || loadUpdate().State != upDone {
		t.Errorf("held %v, %+v", pc.held, loadUpdate())
	}
}

// The real lock: the second one is refused, and gets it when the first ends.
func TestTakeTurn(t *testing.T) {
	if !elevated() {
		t.Skip("the folder belongs to administrators")
	}
	oD := adminDir
	defer func() { adminDir = oD }()
	dir := filepath.Join(t.TempDir(), "whitehat")
	adminDir = func() string { return dir }
	release, err := takeTurn()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := takeTurn(); err == nil {
		t.Error("two have the turn")
	}
	release()
	release, err = takeTurn()
	if err != nil {
		t.Fatal(err)
	}
	release()
}

// Cut short while the setup program ran: the new program is there, but not
// everything that belongs to it.
func TestUpdateCutShortInItsSetup(t *testing.T) {
	ctx := context.Background()
	pc, n := after04(t, upInstalling)
	n.Since = time.Now().UTC()
	pc.note(n)
	if hourly(ctx, pc.env, "alone", noon.Add(time.Hour)) || len(pc.ran) > 0 || loadUpdate().State != upInstalling {
		t.Errorf("its setup program may still be running: %v", pc.ran)
	}
	n.Since = time.Now().Add(-setupLimit).UTC()
	pc.note(n)
	page := pc.page
	pc.page = map[string][]byte{}
	if hourly(ctx, pc.env, "alone", noon.Add(2*time.Hour)) || loadUpdate().State != upInstalling {
		t.Errorf("without the release page: %+v", loadUpdate())
	}
	pc.page = page
	if !hourly(ctx, pc.env, "off", noon.Add(3*time.Hour)) || loadUpdate().State != upDone || pc.ran[0] != "setup 0.5.0" {
		t.Errorf("the setup program was not run to its end: %v, %+v", pc.ran, loadUpdate())
	}

	// The page stays away: after a day the version is tried out as it is.
	pc, _ = after04(t, upInstalling)
	pc.page = map[string][]byte{}
	if !hourly(ctx, pc.env, "off", noon.Add(25*time.Hour)) || loadUpdate().State != upDone || pc.setups() != 0 {
		t.Errorf("%v, %+v", pc.ran, loadUpdate())
	}

	// Its setup program fails the second time as well.
	pc, _ = after04(t, upInstalling)
	pc.fails["setup 0.5.0"] = true
	if !hourly(ctx, pc.env, "off", noon.Add(3*time.Hour)) || loadUpdate().State != upUndone || pc.installed() != "0.4.0" {
		t.Errorf("%v, %+v", pc.ran, loadUpdate())
	}
}

// A version that does not work is noted as such before the one before it is
// put back, so that a run cut short there does not lead to installing it
// again and again.
func TestUndoCutShort(t *testing.T) {
	ctx := context.Background()
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	pc.fails["0.5.0 drill"] = true
	seen := false
	pc.cut = func(ran string) error {
		if ran == "0.4.0 -quiet" {
			n := loadUpdate()
			seen = n.State == upUndoing && slices.Contains(n.Never, "0.5.0") && n.Why != ""
		}
		return nil
	}
	if !hourly(ctx, pc.env, "alone", noon) || !seen {
		t.Errorf("the note while the old version was put back: %v", pc.ran)
	}

	// The old version is back, and the note was never ended.
	pc = newPC(t, "0.4.0")
	pc.publish("0.5.0")
	old := way("0.4.0")
	keepSetup(old, shaOf(old), previousSetup("0.4.0"))
	pc.note(updateNote{From: "0.4.0", To: "0.5.0", At: noon, State: upUndoing, Why: "it did not pass the drill", Previous: shaOf(old), Never: []string{"0.5.0"}})
	if !hourly(ctx, pc.env, "alone", noon.Add(time.Hour)) || loadUpdate().State != upUndone || !slices.Equal(pc.told, []string{notify.Undone}) {
		t.Errorf("told %v, %+v", pc.told, loadUpdate())
	}
	for h := range 72 {
		hourly(ctx, pc.env, "alone", noon.Add(time.Duration(h+2)*time.Hour))
	}
	if pc.installed() != "0.4.0" || slices.Contains(pc.ran, "setup 0.5.0") {
		t.Errorf("the version that did not work is back: %v", pc.ran)
	}

	// The new version is still there.
	pc, n := after04(t, upUndoing)
	n.Why, n.Never = "it did not pass the drill", []string{"0.5.0"}
	pc.note(n)
	if !hourly(ctx, pc.env, "off", noon.Add(time.Hour)) || pc.installed() != "0.4.0" || loadUpdate().State != upUndone {
		t.Errorf("%v, %+v", pc.ran, loadUpdate())
	}
}

// Ctrl+C says nothing about the version that was being tried out.
func TestUpdateStoppedByThePerson(t *testing.T) {
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	ctx, stop := context.WithCancel(context.Background())
	pc.cut = func(ran string) error {
		if ran == "0.5.0 drill" {
			stop()
			return context.Canceled
		}
		return nil
	}
	changed, err := installRelease(ctx, pc.env, "0.5.0", updateNote{}, true, noon)
	if n := loadUpdate(); !changed || err == nil || pc.installed() != "0.5.0" || n.State != upChecking || len(n.Never) > 0 || len(pc.told) > 0 {
		t.Fatalf("%v, told %v, %+v", err, pc.told, n)
	}
	pc.cut = nil
	pc.restart()
	if !hourly(context.Background(), pc.env, "off", noon.Add(time.Hour)) || loadUpdate().State != upDone {
		t.Errorf("the next run did not finish it: %+v", loadUpdate())
	}

	// Pressed while the setup program runs: that comes to its end all the same.
	pc = newPC(t, "0.4.0")
	pc.publish("0.5.0")
	ctx, stop = context.WithCancel(context.Background())
	inner := runProgram
	runProgram = func(c context.Context, path string, args ...string) (string, error) {
		if strings.Contains(path, "update-0.5.0") {
			stop()
			if c.Err() != nil {
				return "", errors.New("the setup program was ended with the window")
			}
		}
		return inner(c, path, args...)
	}
	put := putInPlace
	putInPlace = func(c context.Context, b []byte) error {
		stop()
		if c.Err() != nil {
			return errors.New("the program was not put there whole")
		}
		return put(c, b)
	}
	installRelease(ctx, pc.env, "0.5.0", updateNote{}, true, noon)
	if n := loadUpdate(); pc.installed() != "0.5.0" || n.State != upChecking {
		t.Errorf("%+v", n)
	}

	// Pressed before anything was installed.
	pc = newPC(t, "0.4.0")
	pc.publish("0.5.0")
	ctx, stop = context.WithCancel(context.Background())
	stop()
	if changed, err := installRelease(ctx, pc.env, "0.5.0", updateNote{}, true, noon); changed || err == nil || pc.installed() != "0.4.0" || loadUpdate().Try.To != "0.5.0" {
		t.Errorf("%v, %+v", err, loadUpdate())
	}
}

// A version that does not work and cannot be taken back is said, under that
// very version, and tried again every six hours.
func TestUpdateStuckIsSaidAndTriedAgain(t *testing.T) {
	ctx := context.Background()
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	pc.fails["0.5.0 drill"], pc.fails["setup 0.4.0"] = true, true
	hourly(ctx, pc.env, "alone", noon)
	pc.restart()
	n := loadUpdate()
	if n.State != upStuck || !strings.Contains(updateTrouble(n, noon.Add(30*24*time.Hour)), "could not be put back") {
		t.Fatalf("not on the list: %q, %+v", updateTrouble(n, noon), n)
	}
	ran := pc.setups()
	if hourly(ctx, pc.env, "alone", noon.Add(time.Hour)) || pc.setups() != ran {
		t.Error("tried again at once")
	}
	for range 2 {
		n = loadUpdate()
		n.Since = time.Now().Add(-agent.ReachRetry).UTC()
		pc.note(n)
		if !hourly(ctx, pc.env, "alone", noon.Add(7*time.Hour)) || loadUpdate().State != upStuck {
			t.Errorf("not tried again: %+v", loadUpdate())
		}
	}
	if !slices.Equal(pc.told, []string{notify.Stuck}) {
		t.Errorf("told %v", pc.told)
	}
	// What was in the way is gone.
	pc.fails["setup 0.4.0"] = false
	n = loadUpdate()
	n.Since = time.Now().Add(-agent.ReachRetry).UTC()
	pc.note(n)
	if !hourly(ctx, pc.env, "alone", noon.Add(14*time.Hour)) || pc.installed() != "0.4.0" || loadUpdate().State != upUndone || pc.told[len(pc.told)-1] != notify.Undone {
		t.Errorf("told %v, %+v", pc.told, loadUpdate())
	}

	// The owner installed the old version by hand.
	pc = newPC(t, "0.4.0")
	pc.note(updateNote{From: "0.4.0", To: "0.5.0", At: noon, State: upStuck, Why: "it does not start", Back: "a file was in use", Never: []string{"0.5.0"}})
	if hourly(ctx, pc.env, "alone", noon.Add(time.Hour)) || loadUpdate().State != upUndone {
		t.Errorf("%+v", loadUpdate())
	}
}

// An update nobody finishes is said after a day.
func TestUpdateLeftLying(t *testing.T) {
	_, n := after04(t, upChecking)
	if got := updateTrouble(n, noon.Add(3*time.Hour)); got != "" {
		t.Errorf("said at once: %q", got)
	}
	if got := updateTrouble(n, noon.Add(25*time.Hour)); !strings.Contains(got, " update -apply") {
		t.Errorf("not said: %q", got)
	}
}

// The live watch that crashes under the new version leaves no trace in its
// task, which always ends with code 0.
func TestUpdateIsTakenBackWhenTheLiveWatchIsGone(t *testing.T) {
	task := health.Task{Name: health.WatchTask, State: "Ready", Program: `C:\Windows\System32\conhost.exe`, Arguments: `--headless "C:\Program Files\whitehat\whitehat.exe" watch -popup -env "C:\env"`, Last: noon.Format(time.RFC3339)}
	status := func(pc *aPC, version string) {
		b, _ := json.Marshal(watch.Status{At: time.Now().UTC(), Version: version, Interval: 60})
		os.WriteFile(filepath.Join(pc.env, watch.StatusName), b, 0o640)
	}
	for name, c := range map[string]struct {
		start func(pc *aPC) // what happens when its task is started
		want  string
	}{
		"crashes": {func(pc *aPC) {
			pc.tasks[0].Last = time.Now().UTC().Format(time.RFC3339)
		}, upUndone},
		"hangs": {func(pc *aPC) {
			pc.tasks[0].Last, pc.tasks[0].State = time.Now().UTC().Format(time.RFC3339), "Running"
		}, upUndone},
		"nobody is signed in": {func(*aPC) {}, upDone},
		"runs the second time": {func(pc *aPC) {
			status(pc, "0.5.0")
		}, upDone},
	} {
		t.Run(name, func(t *testing.T) {
			pc := newPC(t, "0.4.0")
			pc.publish("0.5.0")
			pc.tasks = []health.Task{task}
			status(pc, "0.4.0")
			pc.started = func(string) { c.start(pc) }
			// The live watch counts as running by the clock of this computer.
			if _, err := installRelease(context.Background(), pc.env, "0.5.0", updateNote{}, false, time.Now().UTC()); loadUpdate().State != c.want {
				t.Errorf("%v, %+v", err, loadUpdate())
			}
			if !loadUpdate().Watched {
				t.Error("it did not count as running before")
			}
		})
	}
}

// What the owner does is not told as whitehat's own doing, and is no trouble.
func TestUpdateAskedFor(t *testing.T) {
	ctx := context.Background()
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	if err := applyUpdate(ctx, pc.env, updateNote{}, noon); err != nil || pc.installed() != "0.5.0" || len(pc.told) > 0 {
		t.Fatalf("%v, told %v", err, pc.told)
	}
	pc.restart()
	if err := undoUpdate(ctx, pc.env, loadUpdate()); err != nil || pc.installed() != "0.4.0" || len(pc.told) > 0 {
		t.Fatalf("%v, told %v", err, pc.told)
	}
	pc.restart()
	n := loadUpdate()
	if got := updateTrouble(n, noon); got != "" || !strings.Contains(updateText(n), "You took the update to 0.5.0 back") || strings.Contains(updateText(n), "did not work") {
		t.Errorf("%q, %q", got, updateText(n))
	}
	if why := notYet(pc.env, "0.5.0", "alone", n, noon); !strings.Contains(why, "you took it back") || strings.Contains(why, "did not work") {
		t.Errorf("not yet: %q", why)
	}
	if hourly(ctx, pc.env, "alone", noon.Add(9*time.Hour)) || pc.installed() != "0.4.0" {
		t.Error("what the owner took back was installed again")
	}
	// Asked for once more, it is installed, and is not held against it later.
	if err := applyUpdate(ctx, pc.env, loadUpdate(), noon.Add(10*time.Hour)); err != nil || pc.installed() != "0.5.0" || len(loadUpdate().Never) > 0 {
		t.Errorf("%v, %+v", err, loadUpdate())
	}

	// One that whitehat installed by itself, and one it took back, are told.
	pc = newPC(t, "0.4.0")
	pc.publish("0.5.0")
	hourly(ctx, pc.env, "alone", noon)
	if !slices.Equal(pc.told, []string{notify.Updated}) {
		t.Errorf("told %v", pc.told)
	}
	pc = newPC(t, "0.4.0")
	pc.publish("0.5.0")
	pc.fails["0.5.0 charter"] = true
	if err := applyUpdate(ctx, pc.env, updateNote{}, noon); err == nil || !slices.Equal(pc.told, []string{notify.Undone}) {
		t.Errorf("%v, told %v", err, pc.told)
	}
	if updateTrouble(loadUpdate(), noon) == "" {
		t.Error("a version that does not work here is not said")
	}
}

// The window was closed while the new version was being tried out, on a
// computer without the hourly task.
func TestUpdateFinishedOrUndoneByHand(t *testing.T) {
	ctx := context.Background()
	pc, n := after04(t, upChecking)
	if err := applyUpdate(ctx, pc.env, n, noon.Add(time.Hour)); err != nil || loadUpdate().State != upDone {
		t.Errorf("%v, %+v", err, loadUpdate())
	}
	for _, state := range []string{upChecking, upInstalling, upUndoing, upStuck, upDone} {
		pc, n = after04(t, state)
		if err := undoUpdate(ctx, pc.env, n); err != nil || pc.installed() != "0.4.0" || loadUpdate().State != upUndone {
			t.Errorf("%s: %v, %+v", state, err, loadUpdate())
		}
	}
	for _, state := range []string{upUndone, ""} {
		pc, n = after04(t, state)
		if err := undoUpdate(ctx, pc.env, n); err == nil || pc.installed() != "0.5.0" {
			t.Errorf("%q: %v", state, err)
		}
	}
	pc = newPC(t, "0.4.0")
	if err := applyUpdate(ctx, pc.env, updateNote{From: "0.4.0", To: "0.5.0", At: noon, State: upInstalling}, noon.Add(time.Hour)); err != nil || pc.installed() != "0.4.0" {
		t.Errorf("nothing newer: %v", err)
	}
}

// The owner's phone is told of an unsigned release once, also when the first
// tries failed for another reason.
func TestUnsignedIsTold(t *testing.T) {
	ctx := context.Background()
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	list := pc.page[selfcheck.SumsURL("0.5.0")]
	delete(pc.page, selfcheck.SumsURL("0.5.0"))
	delete(pc.page, selfcheck.SigURL("0.5.0"))
	now := noon
	for range 8 {
		hourly(ctx, pc.env, "alone", now)
		now = now.Add(time.Hour)
	}
	if len(pc.told) > 0 || loadUpdate().Try.To != "0.5.0" {
		t.Errorf("told %v, %+v", pc.told, loadUpdate())
	}
	pc.page[selfcheck.SumsURL("0.5.0")] = list
	for range 60 {
		hourly(ctx, pc.env, "alone", now)
		now = now.Add(time.Hour)
	}
	if !slices.Equal(pc.told, []string{notify.Unsigned}) {
		t.Errorf("told %v", pc.told)
	}
}

// The hourly task asks for the list of releases at each run, so a computer
// that updates alone sees a new release within the hour, not within seven.
func TestReleasesAskedEachHour(t *testing.T) {
	ctx := context.Background()
	newPC(t, "0.4.0")
	asked, clock := 0, noon
	fetchReleases = func(_ context.Context, st *feeds.Store) error {
		asked++
		p := filepath.Join(st.Dir, "whitehat", "releases.json")
		os.MkdirAll(filepath.Dir(p), 0o750)
		os.WriteFile(p+".meta.json", []byte(`{"checked_at":"`+clock.Format(time.RFC3339)+`"}`), 0o640)
		return os.WriteFile(p, []byte(`[{"tag_name":"v0.5.0"}]`), 0o640)
	}
	at := func(d time.Duration) {
		t.Helper()
		if v, ok, err := ownReleases(ctx, noon.Add(d), false); v != "0.5.0" || !ok || err != nil {
			t.Fatal(d, v, ok, err)
		}
	}
	// The run on the hour fetched it some seconds late.
	clock = noon.Add(13 * time.Second)
	at(13 * time.Second)
	at(30 * time.Minute)
	if asked != 1 {
		t.Fatalf("asked %d times within the hour", asked)
	}
	clock = noon.Add(time.Hour)
	at(time.Hour)
	if asked != 2 {
		t.Errorf("the next hourly run did not ask: %d", asked)
	}
}

// What runs with administrator rights writes to no folder the account could
// change, and does not use one it could have made.
func TestUpdateUsesItsOwnFolder(t *testing.T) {
	ctx := context.Background()
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	if v, ok, err := ownReleases(ctx, noon, true); v != "0.5.0" || !ok || err != nil {
		t.Fatal(v, ok, err)
	}
	if _, err := os.Stat(filepath.Join(adminDir(), updateFolder, "feeds", "whitehat", "releases.json")); err != nil {
		t.Error(err)
	}
	pc.unsafe["feeds"] = true
	if v, ok, err := ownReleases(ctx, noon, true); ok || err == nil {
		t.Errorf("a list someone else could change was used: %s", v)
	}
	if err := applyUpdate(ctx, pc.env, updateNote{}, noon); err == nil || len(pc.ran) > 0 {
		t.Errorf("%v, ran %v", err, pc.ran)
	}
	pc = newPC(t, "0.4.0")
	pc.listFails = true
	if err := applyUpdate(ctx, pc.env, updateNote{}, noon); err == nil || !strings.Contains(err.Error(), "could not be fetched") {
		t.Errorf("without a list: %v", err)
	}
}

// Each version's setup program has its own file, and only the one the note
// names is kept.
func TestTheWayBackIsTheNotesOwn(t *testing.T) {
	ctx := context.Background()
	pc, n := after04(t, upDone)
	pc.publish("0.6.0")
	delete(pc.page, carrierURL("0.6.0"))
	if _, err := installRelease(ctx, pc.env, "0.6.0", n, false, noon); err == nil {
		t.Fatal("there was nothing to install")
	}
	if b, _ := os.ReadFile(filepath.Join(adminDir(), updateFolder, previousSetup("0.4.0"))); string(b) != string(way("0.4.0")) {
		t.Error("the way back of the last update was replaced by one that installed nothing")
	}
	n = loadUpdate()
	pc.publish("0.6.0")
	if _, err := installRelease(ctx, pc.env, "0.6.0", n, false, noon); err != nil {
		t.Fatal(err)
	}
	left, _ := filepath.Glob(filepath.Join(adminDir(), updateFolder, "*"+keptEnd()))
	if len(left) != 1 || filepath.Base(left[0]) != previousSetup("0.5.0") {
		t.Errorf("kept: %v", left)
	}
}

// A computer read over SSH sends no table about its own whitehat; the version
// that did the reading says which one is installed there.
func TestUpdateFollowsAComputerReadOverSSH(t *testing.T) {
	env := t.TempDir()
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(reachCharter), 0o640)
	inv := filepath.Join(env, "inventory")
	os.MkdirAll(inv, 0o750)
	put := func(version string, at time.Time, tables string) {
		b := fmt.Sprintf(`{"schema":"whitehat.snapshot/v1","host":"pc2","collected_at":%q,"platform":"windows","collector":{"version":%q,"goos":"windows","goarch":"amd64"},"osquery":{"path":"","version":"","sha256":"","flags":null},"tables":{%s}}`, at.Format(time.RFC3339), version, tables)
		if err := os.WriteFile(filepath.Join(inv, "pc2-"+at.Format("20060102T150405Z")+".json"), []byte(b), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	put("0.4.0", noon.Add(-60*time.Hour), "")
	put("0.5.0", noon.Add(-3*time.Hour), "")
	if soaked(env, "0.5.0", noon) {
		t.Error("one look is not two hours")
	}
	put("0.5.0", noon.Add(-30*time.Minute), "")
	if !soaked(env, "0.5.0", noon) {
		t.Error("two hours of it, read over SSH, do not count")
	}
	// Its own inventory in between says that a task fails there.
	put("0.5.0", noon.Add(-time.Hour), `"whitehat_self":{"rows":[{"kind":"version","value":"0.5.0"},{"kind":"problem","task":"whitehat agent round","code":"failed","detail":"result 2"}]}`)
	if soaked(env, "0.5.0", noon) {
		t.Error("trouble there was passed over")
	}
	put("0.5.0", noon.Add(-45*time.Minute), `"whitehat_self":{"rows":[{"kind":"version","value":"0.5.0"}]}`)
	if !soaked(env, "0.5.0", noon) {
		t.Error("trouble that is over still counts")
	}
}

// The look at whitehat's own files keeps out of the way of an update, and a
// whitehat that was replaced does not judge its successor.
func TestSelfCheckDuringAnUpdate(t *testing.T) {
	ctx := context.Background()
	pc, n := after04(t, upChecking)
	os.MkdirAll(filepath.Join(pc.env, agent.Dir), 0o750)
	os.WriteFile(pc.exe, []byte("whitehat changed"), 0o750)
	n.Since = time.Now().UTC()
	pc.note(n)
	if _, did := selfStep(ctx, pc.env, false, noon); did || len(pc.told) > 0 {
		t.Errorf("looked during an update: %v", pc.told)
	}
	n.State = upDone
	pc.note(n)

	// This whitehat was started from another file than the one there now.
	startedFrom.path, startedFrom.stamp = pc.exe, "another"
	if _, did := selfStep(ctx, pc.env, false, noon); did || len(pc.told) > 0 || loadSelfNote(pc.env).Version != "" {
		t.Errorf("the successor was judged: %v", pc.told)
	}
	selfHeal(ctx, pc.env, noon)
	if pc.setups() != 0 {
		t.Error("the successor was replaced")
	}

	startedFrom.stamp = fileStamp(pc.exe)
	if s, did := selfStep(ctx, pc.env, false, noon); !did || s.OK || !slices.Equal(pc.told, []string{notify.Self}) {
		t.Errorf("a changed file: did %v, %+v, told %v", did, s, pc.told)
	}
	// The same again is not told again; something else that is wrong is.
	later := noon.Add(selfEvery)
	selfStep(ctx, pc.env, false, later)
	delete(pc.page, selfcheck.SigURL("0.5.0"))
	selfStep(ctx, pc.env, false, later.Add(selfEvery))
	if !slices.Equal(pc.told, []string{notify.Self, notify.Unsigned}) {
		t.Errorf("told %v", pc.told)
	}
}

// A repair that does not go through is told once, not every hour.
func TestFailedRepairIsToldOnce(t *testing.T) {
	pc := newPC(t, "0.4.0")
	os.WriteFile(pc.exe, []byte("whitehat changed"), 0o750)
	pc.fails["setup 0.4.0"] = true
	for h := range 5 {
		selfHeal(context.Background(), pc.env, noon.Add(time.Duration(h)*time.Hour))
	}
	if !slices.Equal(pc.told, []string{notify.Self}) || pc.setups() != 5 {
		t.Errorf("told %v after %d tries", pc.told, pc.setups())
	}
}

// What "whitehat update" promises fits the copy it is asked of.
func TestNotHere(t *testing.T) {
	pc := newPC(t, "0.4.0")
	if why := notHere(); why != "" {
		t.Errorf("the installed copy: %q", why)
	}
	thisOS = "freebsd"
	if !strings.Contains(notHere(), "Linux and macOS only") {
		t.Error(notHere())
	}
	thisOS, Version = pcOS, "0.4.0-dev"
	if !strings.Contains(notHere(), "your own") {
		t.Error(notHere())
	}
	Version = "0.4.0"
	selfExe = func() (string, error) { return filepath.Join(pc.env, "whitehat.exe"), nil }
	if !strings.Contains(notHere(), "not the installed whitehat") {
		t.Error(notHere())
	}
}
