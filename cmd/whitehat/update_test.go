package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/agent"
	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/health"
	"whitehat/internal/relsign"
	"whitehat/internal/selfcheck"
)

// aPC is a made-up computer with whitehat installed and a made-up release
// page. An installed program is a file that says "whitehat <version>", a
// setup program one that says "setup <version>"; running the setup program
// writes the installed one. Where pcOS is linux or darwin there is no setup
// program: the release is a package with the program in it.
type aPC struct {
	t         *testing.T
	env       string
	exe       string            // the installed program
	page      map[string][]byte // the release page, by address
	newest    string
	priv      ed25519.PrivateKey
	ran       []string
	fails     map[string]bool // "0.5.0 drill": that command fails; "setup 0.4.0": so does that setup
	tasks     []health.Task
	started   func(name string)
	unsafe    map[string]bool // files that others could change
	listFails bool
	held      bool                   // another whitehat has the turn
	told      []string               // the messages to the owner's phone
	cut       func(ran string) error // called before a program is run; an error ends the run there
}

// hourly is the hourly task's run, as far as it concerns updates.
func hourly(ctx context.Context, dir, rule string, now time.Time) bool {
	return keepItself(ctx, dir, rule, false, now)
}

func shaOf(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func signAs(t *testing.T, priv ed25519.PrivateKey, version string, list []byte) []byte {
	t.Helper()
	sig, err := relsign.Sign(priv, version, list)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(sig)
}

func newPC(t *testing.T, running string) *aPC {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir()) // as whitehat names its own file
	if err != nil {
		t.Fatal(err)
	}
	pc := &aPC{t: t, env: filepath.Join(root, "env"), exe: filepath.Join(root, "Program Files", "whitehat", "whitehat.exe"),
		page: map[string][]byte{}, fails: map[string]bool{}, unsafe: map[string]bool{}}
	own := filepath.Join(root, "own")
	for _, d := range []string{pc.env, filepath.Dir(pc.exe)} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pc.priv = priv
	oV, oF, oE, oK, oEl, oA, oAE, oAP, oOS, oR, oI, oL, oS, oFR := Version, selfFetch, selfExe, releaseKeys, elevated, adminDir, adminEnsure, adminProblem, thisOS, runProgram, installedCopy, listTasks, startTask, fetchReleases
	oWW, oRW, oUP, oTT, oSF, oSM, oPr := watchWait, roundWait, updatePoll, takeTurn, startedFrom, tellAway, adminPrivate
	oAr, oIn, oIP := thisArch, putInPlace, installPath
	t.Cleanup(func() {
		Version, selfFetch, selfExe, releaseKeys, elevated, adminDir, adminEnsure, adminProblem, thisOS, runProgram, installedCopy, listTasks, startTask, fetchReleases = oV, oF, oE, oK, oEl, oA, oAE, oAP, oOS, oR, oI, oL, oS, oFR
		watchWait, roundWait, updatePoll, takeTurn, startedFrom, tellAway, adminPrivate = oWW, oRW, oUP, oTT, oSF, oSM, oPr
		thisArch, putInPlace, installPath = oAr, oIn, oIP
	})
	Version, thisOS, thisArch = running, pcOS, "amd64"
	installPath = func() string { return pc.exe }
	putInPlace = func(_ context.Context, b []byte) error {
		v := strings.TrimPrefix(string(b), "whitehat ")
		if pc.cut != nil {
			if err := pc.cut(v + " -quiet"); err != nil {
				return err
			}
		}
		pc.ran = append(pc.ran, "setup "+v)
		if pc.fails["setup "+v] {
			return errors.New("the disk is full")
		}
		return os.WriteFile(pc.exe, b, 0o750)
	}
	takeTurn = func() (func(), error) {
		if pc.held {
			return nil, admindir.ErrHeld
		}
		pc.held = true
		return func() { pc.held = false }, nil
	}
	tellAway = func(_ context.Context, _, kind string, _ int) { pc.told = append(pc.told, kind) }
	watchWait, roundWait, updatePoll = 20*time.Millisecond, 20*time.Millisecond, time.Millisecond
	releaseKeys = func() []relsign.Key { return []relsign.Key{{Name: "main", Pub: pub}} }
	elevated = func() bool { return true }
	adminDir = func() string { return own }
	adminEnsure = func(d string) error { return os.MkdirAll(d, 0o750) }
	adminPrivate = adminEnsure
	adminProblem = func(p string) string {
		if pc.unsafe[filepath.Base(p)] {
			return "someone else may change it"
		}
		return ""
	}
	installedCopy = func() string { return pc.exe }
	selfExe = func() (string, error) { return pc.exe, nil }
	selfFetch = func(_ context.Context, url string, _ int64) ([]byte, error) {
		if b, ok := pc.page[url]; ok {
			return b, nil
		}
		return nil, fmt.Errorf("%s: %w", url, selfcheck.ErrNotThere)
	}
	fetchReleases = func(_ context.Context, st *feeds.Store) error {
		if pc.listFails {
			return errors.New("no network")
		}
		p := filepath.Join(st.Dir, "whitehat", "releases.json")
		os.MkdirAll(filepath.Dir(p), 0o750)
		return os.WriteFile(p, []byte(`[{"tag_name":"v`+pc.newest+`"}]`), 0o640)
	}
	listTasks = func(context.Context) ([]health.Task, error) { return pc.tasks, nil }
	startTask = func(_ context.Context, name string) error {
		if pc.started != nil {
			pc.started(name)
		}
		return nil
	}
	runProgram = func(_ context.Context, path string, args ...string) (string, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		kind, v, _ := strings.Cut(string(b), " ")
		if pc.cut != nil {
			if err := pc.cut(v + " " + args[0]); err != nil {
				return "", err
			}
		}
		if kind == "setup" {
			pc.ran = append(pc.ran, "setup "+v)
			if pc.fails["setup "+v] {
				return "access is denied", errors.New("exit status 1")
			}
			return "", os.WriteFile(pc.exe, []byte("whitehat "+v), 0o750)
		}
		pc.ran = append(pc.ran, v+" "+args[0])
		if pc.fails[v+" "+args[0]] {
			return "", errors.New("exit status 1")
		}
		return "whitehat " + v + "\n", nil
	}
	if err := os.WriteFile(pc.exe, []byte("whitehat "+running), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pc.env, "CHARTER.md"), []byte(reachCharter), 0o640); err != nil {
		t.Fatal(err)
	}
	pc.publish(running)
	return pc
}

// pcOS is the system the made-up computers of these tests run.
var pcOS = "windows"

// way is the file kept of a release: on Windows its setup program, elsewhere
// the program itself.
func way(v string) []byte {
	if bySetup() {
		return []byte("setup " + v)
	}
	return []byte("whitehat " + v)
}

// carrierURL is where a release's setup program or package is published.
func carrierURL(v string) string {
	name := selfcheck.SetupName(v)
	if !bySetup() {
		name = selfcheck.ZipName(v, thisOS, thisArch)
	}
	return selfcheck.Base + "v" + v + "/" + name
}

// released is what is published there.
func (pc *aPC) released(v string) []byte {
	if bySetup() {
		return way(v)
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range [][2]string{{"README.md", "x"}, {"whitehat", "whitehat " + v}} {
		w, err := z.Create(strings.TrimSuffix(selfcheck.ZipName(pc.newest, thisOS, thisArch), ".zip") + "/" + f[0])
		if err == nil {
			_, err = w.Write([]byte(f[1]))
		}
		if err != nil {
			pc.t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		pc.t.Fatal(err)
	}
	return b.Bytes()
}

// publish puts a release on the page, signed by the owner.
func (pc *aPC) publish(v string) {
	pc.newest = v
	setup, exe := pc.released(v), []byte("whitehat "+v)
	list := shaOf(setup) + "  " + filepath.Base(carrierURL(v)) + "\n" + shaOf(exe) + "  " + selfcheck.ExeName(thisOS, thisArch) + "\n"
	pc.page[selfcheck.SumsURL(v)] = []byte(list)
	pc.page[selfcheck.SigURL(v)] = signAs(pc.t, pc.priv, v, []byte(list))
	pc.page[carrierURL(v)] = setup
}

func (pc *aPC) installed() string {
	b, _ := os.ReadFile(pc.exe)
	return strings.TrimPrefix(string(b), "whitehat ")
}

func (pc *aPC) setups() int {
	n := 0
	for _, r := range pc.ran {
		if strings.HasPrefix(r, "setup ") {
			n++
		}
	}
	return n
}

var noon = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

func TestUpdateInstallsANewerSignedRelease(t *testing.T) {
	pc := newPC(t, "0.4.0")
	ctx := context.Background()
	if hourly(ctx, pc.env, "alone", noon) || len(pc.ran) > 0 {
		t.Fatal("something was run without a newer release")
	}
	pc.publish("0.5.0")
	if hourly(ctx, pc.env, "off", noon) || len(pc.ran) > 0 {
		t.Fatal("it updated itself with self_update: off")
	}
	if !hourly(ctx, pc.env, "alone", noon) || pc.installed() != "0.5.0" {
		t.Fatalf("the newer release was not installed: %v", pc.ran)
	}
	n := loadUpdate()
	if n.State != "done" || n.From != "0.4.0" || n.To != "0.5.0" || n.Previous != shaOf(way("0.4.0")) {
		t.Errorf("the note: %+v", n)
	}
	if b, _ := os.ReadFile(filepath.Join(adminDir(), updateFolder, previousSetup("0.4.0"))); string(b) != string(way("0.4.0")) {
		t.Error("the way back was not put by")
	}
	for _, want := range []string{"0.5.0 version", "0.5.0 drill", "0.5.0 charter"} {
		if !strings.Contains(strings.Join(pc.ran, ","), want) {
			t.Errorf("the new version was not asked for %q: %v", want, pc.ran)
		}
	}
	if updateTrouble(n, noon) != "" {
		t.Error("an update that went well is said to be trouble")
	}
}

// What is not signed by the owner for exactly that version is never run, and
// neither is anything else a changed release page could offer.
func TestUpdateRunsNothingUnsigned(t *testing.T) {
	const v = "0.5.0"
	_, other, _ := ed25519.GenerateKey(nil)
	for name, spoil := range map[string]func(pc *aPC){
		"no signature": func(pc *aPC) { delete(pc.page, selfcheck.SigURL(v)) },
		"another key": func(pc *aPC) {
			pc.page[selfcheck.SigURL(v)] = signAs(pc.t, other, v, pc.page[selfcheck.SumsURL(v)])
		},
		"a changed list and setup program": func(pc *aPC) {
			bad := pc.released("evil")
			pc.page[carrierURL(v)] = bad
			pc.page[selfcheck.SumsURL(v)] = []byte(strings.Replace(string(pc.page[selfcheck.SumsURL(v)]), shaOf(pc.released(v)), shaOf(bad), 1))
		},
		"a changed setup program": func(pc *aPC) {
			pc.page[carrierURL(v)] = pc.released("evil")
		},
		"the old release under a new number": func(pc *aPC) {
			pc.page[selfcheck.SumsURL(v)] = pc.page[selfcheck.SumsURL("0.4.0")]
			pc.page[selfcheck.SigURL(v)] = pc.page[selfcheck.SigURL("0.4.0")]
		},
		"no way back": func(pc *aPC) { delete(pc.page, selfcheck.SigURL("0.4.0")) },
		"a folder others can change": func(pc *aPC) {
			pc.unsafe[kept("update", v)] = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			pc := newPC(t, "0.4.0")
			pc.publish(v)
			spoil(pc)
			now := noon
			for range 30 { // a day and more of hourly runs
				hourly(context.Background(), pc.env, "alone", now)
				now = now.Add(time.Hour)
			}
			if pc.installed() != "0.4.0" || pc.setups() > 0 {
				t.Fatalf("something was installed: %v", pc.ran)
			}
			n := loadUpdate()
			if n.State != "" || n.Try.To != v || n.Try.Tries != updateTries || n.Try.Why == "" {
				t.Errorf("the note: %+v", n)
			}
			if !strings.Contains(updateTrouble(n, now), "was not installed") {
				t.Errorf("the owner is not told: %q", updateTrouble(n, now))
			}
		})
	}
}

// An older release is never installed, signed or not.
func TestUpdateNeverGoesBackByItself(t *testing.T) {
	pc := newPC(t, "0.4.0")
	pc.publish("0.3.9")
	if hourly(context.Background(), pc.env, "alone", noon) || len(pc.ran) > 0 {
		t.Error("an older release was installed")
	}
	if changed, err := installRelease(context.Background(), pc.env, "0.3.9", updateNote{}, false, noon); changed || err == nil {
		t.Error("an older release was installed when named")
	}
	if changed, err := installRelease(context.Background(), pc.env, "0.4.0", updateNote{}, false, noon); changed || err == nil {
		t.Error("the same release was installed as an update")
	}
}

func TestUpdateIsTakenBackWhenItDoesNotWork(t *testing.T) {
	for _, broken := range []string{"version", "drill", "charter"} {
		t.Run(broken, func(t *testing.T) {
			pc := newPC(t, "0.4.0")
			pc.publish("0.5.0")
			pc.fails["0.5.0 "+broken] = true
			ctx := context.Background()
			if !hourly(ctx, pc.env, "alone", noon) || pc.installed() != "0.4.0" {
				t.Fatalf("the old version is not back: %v", pc.ran)
			}
			n := loadUpdate()
			if n.State != "undone" || len(n.Never) != 1 || n.Never[0] != "0.5.0" || !strings.Contains(updateTrouble(n, noon), "taken back") {
				t.Errorf("the note: %+v", n)
			}
			before := pc.setups()
			if hourly(ctx, pc.env, "alone", noon.Add(9*time.Hour)) || pc.setups() != before {
				t.Error("the release that did not work was tried again")
			}
			// A later release is tried.
			pc.publish("0.6.0")
			if !hourly(ctx, pc.env, "alone", noon.Add(10*time.Hour)) || pc.installed() != "0.6.0" {
				t.Error("a later release was not installed")
			}
			if n := loadUpdate(); len(n.Never) != 1 {
				t.Errorf("what was taken back is forgotten: %+v", n)
			}
		})
	}
}

// The scheduled tasks that worked before must work after.
func TestUpdateIsTakenBackWhenItsTasksFail(t *testing.T) {
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	// The task names its program the way Windows does.
	round := health.Task{Name: health.RoundTask, State: "Ready", Program: `C:\Program Files\whitehat\whitehat.exe`, Last: noon.Format(time.RFC3339)}
	pc.tasks = []health.Task{round}
	pc.started = func(string) {
		bad := round
		bad.Result, bad.Last = 2, time.Now().UTC().Format(time.RFC3339)
		pc.tasks = []health.Task{bad}
	}
	if !hourly(context.Background(), pc.env, "alone", noon) || pc.installed() != "0.4.0" || loadUpdate().State != "undone" {
		t.Errorf("a version whose round fails stayed: %+v", loadUpdate())
	}

	// A round that failed before the update says nothing about it.
	pc = newPC(t, "0.4.0")
	pc.publish("0.5.0")
	bad := round
	bad.Result = 2
	pc.tasks = []health.Task{bad}
	if !hourly(context.Background(), pc.env, "alone", noon) || pc.installed() != "0.5.0" {
		t.Errorf("a version was blamed for what failed before it: %+v", loadUpdate())
	}

	// A round the new version finished is enough.
	pc = newPC(t, "0.4.0")
	pc.publish("0.5.0")
	pc.tasks = []health.Task{round}
	pc.started = func(string) {
		(&agent.Round{At: time.Now().UTC(), Version: "0.5.0"}).Save(pc.env)
	}
	if !hourly(context.Background(), pc.env, "alone", noon) || loadUpdate().State != "done" {
		t.Errorf("the note: %+v", loadUpdate())
	}
}

func TestUpdateStuck(t *testing.T) {
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	pc.fails["0.5.0 drill"], pc.fails["setup 0.4.0"] = true, true
	if !hourly(context.Background(), pc.env, "alone", noon) {
		t.Error("the run goes on as if nothing had changed")
	}
	if n := loadUpdate(); n.State != "stuck" || !strings.Contains(updateText(n), "Install whitehat again") {
		t.Errorf("the note: %+v", n)
	}
}

// A setup program that fails before it replaced anything changes nothing.
func TestUpdateSetupFails(t *testing.T) {
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	pc.fails["setup 0.5.0"] = true
	if hourly(context.Background(), pc.env, "alone", noon) || pc.installed() != "0.4.0" || loadUpdate().State != "" || loadUpdate().Try.To != "0.5.0" {
		t.Errorf("the note: %+v", loadUpdate())
	}
	if _, err := os.Stat(filepath.Join(adminDir(), updateFolder, kept("update", "0.5.0"))); err == nil {
		t.Error("the setup program was left behind")
	}
}

// An update cut short is checked by whichever version is there afterwards.
func TestUpdateInterrupted(t *testing.T) {
	ctx := context.Background()
	pc := newPC(t, "0.5.0") // the new version is installed and runs
	pc.publish("0.4.0")
	keepSetup(way("0.4.0"), shaOf(way("0.4.0")), previousSetup("0.4.0"))
	note := updateNote{From: "0.4.0", To: "0.5.0", At: noon, State: "checking", Previous: shaOf(way("0.4.0")), Charter: true}
	if err := saveUpdate(note); err != nil {
		t.Fatal(err)
	}
	pc.held = true
	if hourly(ctx, pc.env, "off", noon.Add(time.Hour)) || loadUpdate().State != "checking" {
		t.Error("an update that another run is at was taken over")
	}
	pc.held = false
	if !hourly(ctx, pc.env, "off", noon.Add(2*time.Hour)) || loadUpdate().State != "done" {
		t.Errorf("the note: %+v", loadUpdate())
	}
	saveUpdate(note)
	pc.fails["0.5.0 drill"] = true
	if !hourly(ctx, pc.env, "off", noon.Add(2*time.Hour)) || loadUpdate().State != "undone" || pc.installed() != "0.4.0" {
		t.Errorf("the note: %+v", loadUpdate())
	}

	pc = newPC(t, "0.4.0") // it never got as far as installing
	saveUpdate(updateNote{From: "0.4.0", To: "0.5.0", At: noon, State: "installing"})
	if hourly(ctx, pc.env, "off", noon.Add(2*time.Hour)) || loadUpdate().State != "" || loadUpdate().Try.To != "0.5.0" {
		t.Errorf("the note: %+v", loadUpdate())
	}
}

func TestUpdateFollows(t *testing.T) {
	env := t.TempDir()
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(reachCharter), 0o640)
	inv := filepath.Join(env, "inventory")
	os.MkdirAll(inv, 0o750)
	put := func(host, version string, at time.Time, more string) {
		b := `{"schema":"whitehat.snapshot/v1","host":"` + host + `","collected_at":"` + at.Format(time.RFC3339) + `","platform":"windows","collector":{"version":"t","goos":"windows","goarch":"amd64"},"osquery":{"path":"","version":"","sha256":"","flags":null},"tables":{"whitehat_self":{"rows":[{"kind":"version","value":"` + version + `"}` + more + `]}}}`
		if err := os.WriteFile(filepath.Join(inv, host+"-"+at.Format("20060102T150405Z")+".json"), []byte(b), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want bool, when string) {
		t.Helper()
		if got := soaked(env, "0.5.0", noon); got != want {
			t.Errorf("%s: soaked is %v", when, got)
		}
	}
	check(false, "no inventory")
	put("pc2", "0.4.0", noon.Add(-50*time.Hour), "")
	put("pc2", "0.5.0", noon.Add(-90*time.Minute), "")
	check(false, "one look at the new version")
	put("pc2", "0.5.0", noon.Add(-30*time.Minute), "")
	check(false, "an hour of it")
	put("pc2", "0.5.0", noon.Add(-150*time.Minute), "")
	check(true, "two hours of it")
	put("pc2", "0.5.0", noon.Add(-10*time.Minute), `,{"kind":"problem","task":"whitehat agent round","code":"failed","detail":"result 2"}`)
	check(false, "its task fails there")
	put("pc2", "0.4.0", noon.Add(-time.Minute), "")
	check(false, "it went back there")
	if why := notYet(env, "0.5.0", "follow", updateNote{}, noon); !strings.Contains(why, "no other computer") {
		t.Errorf("follow: %q", why)
	}
	if why := notYet(env, "0.5.0", "alone", updateNote{}, noon); why != "" {
		t.Errorf("alone: %q", why)
	}
}

// A computer that follows notes which release it waits for, so that the round
// reads the computer that may run it first about once an hour, not once a day;
// once it has installed that release, it waits for nothing.
func TestUpdateFollowsWithinHours(t *testing.T) {
	ctx := context.Background()
	pc := newPC(t, "0.4.0")
	pc.publish("0.5.0")
	if hourly(ctx, pc.env, "follow", noon) || pc.installed() != "0.4.0" {
		t.Fatal("it did not wait for another computer")
	}
	n := loadUpdate()
	if n.Follows != "0.5.0" || !n.FollowsSince.Equal(noon) {
		t.Fatalf("the note: %+v", n)
	}
	hourly(ctx, pc.env, "follow", noon.Add(time.Hour))
	if n = loadUpdate(); n.Follows != "0.5.0" || !n.FollowsSince.Equal(noon) {
		t.Errorf("the wait began again: %+v", n)
	}

	follow := filepath.Join(t.TempDir(), "CHARTER.md")
	os.WriteFile(follow, []byte(reachCharter+"| self_update | follow |\n"), 0o640)
	c, err := charter.Load(follow)
	if err != nil {
		t.Fatal(err)
	}
	st := agent.State{Hosts: []agent.Host{{Name: "pc1", Local: true}, {Name: "pc2", ReadBy: "0.4.0"}}}
	leads(&st, c, n, noon.Add(time.Hour))
	if st.Hosts[0].Lead || !st.Hosts[1].Lead {
		t.Errorf("an hour into the wait: %+v", st.Hosts)
	}
	st.Hosts[1].Lead = false
	leads(&st, c, n, noon.Add(25*time.Hour))
	if st.Hosts[1].Lead {
		t.Error("a computer that did not run the release in a day is still read every hour")
	}
	st.Hosts[1].ReadBy = "0.5.0"
	leads(&st, c, n, noon.Add(25*time.Hour))
	if !st.Hosts[1].Lead {
		t.Error("a computer that runs the release is not read until this one follows")
	}
	st.Hosts[1].Lead = false
	leads(&st, c, updateNote{}, noon.Add(time.Hour))
	if st.Hosts[1].Lead {
		t.Error("read every hour with nothing to follow")
	}

	// pc2 runs it for two hours: the next hourly run follows.
	inv := filepath.Join(pc.env, "inventory")
	os.MkdirAll(inv, 0o750)
	for _, at := range []time.Time{noon.Add(time.Hour), noon.Add(3*time.Hour + time.Minute)} {
		b := `{"schema":"whitehat.snapshot/v1","host":"pc2","collected_at":"` + at.Format(time.RFC3339) + `","platform":"windows","collector":{"version":"0.5.0","goos":"windows","goarch":"amd64"},"osquery":{"path":"","version":"","sha256":"","flags":null},"tables":{}}`
		if err := os.WriteFile(filepath.Join(inv, "pc2-"+at.Format("20060102T150405Z")+".json"), []byte(b), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if !hourly(ctx, pc.env, "follow", noon.Add(4*time.Hour)) || pc.installed() != "0.5.0" {
		t.Fatalf("it did not follow: %+v", loadUpdate())
	}
	if n = loadUpdate(); n.Follows != "" || !n.FollowsSince.IsZero() {
		t.Errorf("still waiting after it followed: %+v", n)
	}
}

// Its own files are put back only from a release its owner signed.
func TestSelfRepairNeedsTheSignature(t *testing.T) {
	ctx := context.Background()
	pc := newPC(t, "0.4.0")
	os.WriteFile(pc.exe, []byte("whitehat changed"), 0o750)
	r, sums, err := selfLook(ctx, noon)
	if err != nil || thisOS != "windows" {
		t.Fatal(err)
	}
	if sums == nil {
		t.Fatalf("the signed list was not read: %+v", r)
	}
	if err := selfRepair(ctx, sums); err != nil || pc.installed() != "0.4.0" {
		t.Fatalf("not repaired: %v", err)
	}
	// The same page, changed by someone who does not hold the key.
	os.WriteFile(pc.exe, []byte("whitehat changed"), 0o750)
	bad := []byte("setup evil")
	pc.page[carrierURL("0.4.0")] = bad
	pc.page[selfcheck.SumsURL("0.4.0")] = []byte(shaOf(bad) + "  " + selfcheck.SetupName("0.4.0") + "\n")
	ran := pc.setups()
	r, sums, _ = selfLook(ctx, noon)
	if r.Unsigned == "" || sums != nil || !r.Bad() {
		t.Errorf("a list its owner did not sign was believed: %+v", r)
	}
	if err := selfRepair(ctx, sums); err == nil || pc.setups() != ran {
		t.Error("a setup program from an unsigned list was run")
	}
}
