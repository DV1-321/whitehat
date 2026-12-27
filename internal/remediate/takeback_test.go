package remediate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/admindir"
)

var noon = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

// one finds the result of one control.
func one(t *testing.T, rs []Result, id string) Result {
	t.Helper()
	for _, r := range rs {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("%s was not looked at", id)
	return Result{}
}

// A person who presses Fix protections, or Fix this, asks for all of it,
// also for what is right already by then: whitehat looks after it again. That
// a run nobody asked for finds it right means nothing.
func TestAskedAgainAndRightAlready(t *testing.T) {
	ctx := context.Background()
	for name, ask := range map[string]struct {
		do   func(m *machine, opt Options)
		mode string
		ends bool
	}{
		"Fix protections": {func(m *machine, opt Options) { Apply(ctx, m.run, opt) }, "asked", true},
		"Fix this":        {func(m *machine, opt Options) { ApplyOne(ctx, m.run, "control", "uac-on", "here", opt) }, "asked", true},
		"another one":     {func(m *machine, opt Options) { ApplyOne(ctx, m.run, "control", "smb1-off", "here", opt) }, "asked", false},
		"the hourly run":  {func(m *machine, opt Options) { opt.Alone = true; Apply(ctx, m.run, opt) }, ModeAlone, false},
		"a finding's fix": {func(m *machine, opt Options) { ApplyOne(ctx, m.run, "control", "uac-on", "here", opt) }, ModeAlone, false},
	} {
		env := t.TempDir()
		own(t, t.TempDir(), true, noon)
		appendLog(env, logEntry{At: noon.Add(-2 * time.Hour), ID: "uac-on", Where: "here", Action: "fix", Outcome: "fixed", Mode: ModeAlone, Local: true})
		appendLog(env, logEntry{At: noon.Add(-time.Hour), ID: "uac-on", Where: "here", Action: "undo", Outcome: "undone", Mode: "asked", Local: true})
		m := &machine{state: map[string]string{}}
		for _, c := range Controls {
			m.state[c.ID] = "ok"
		}
		ask.do(m, Options{LogDir: env, Where: "here", Mode: ask.mode, Now: noon})
		if _, still := LoadUndone(env).Leaves(true, "here", "control", "uac-on"); still == ask.ends {
			t.Errorf("%s: still taken back %v", name, still)
		}
		if told := len(TakenHere()) != 0; told == ask.ends {
			t.Errorf("%s: another computer is told %v", name, told)
		}
		// What nobody took back needs no line for being right.
		if b, _ := os.ReadFile(ownLog(env)); name == "Fix protections" && strings.Count(string(b), "\n") != 3 {
			t.Errorf("%s wrote:\n%s", name, b)
		}
	}
}

// An Undo pressed while the hourly run is at work counts, although that run
// began before it: what was taken back is looked up right before each change,
// and the log keeps the order things were written in.
func TestUndoneDuringARun(t *testing.T) {
	ctx := context.Background()
	env := t.TempDir()
	own(t, t.TempDir(), true, noon.Add(time.Hour))
	appendLog(env, logEntry{At: noon.Add(-time.Hour), ID: "uac-on", Where: "here", Action: "fix", Outcome: "fixed", Mode: ModeAlone})
	m := &machine{state: map[string]string{"firewall-on": "bad:off for Public", "uac-on": "bad:off"}}
	run := func(ctx context.Context, command, target string) (string, error) {
		if command == control(t, "firewall-on").Fix {
			// The owner presses Undo while the run is at its first fix.
			appendLog(env, logEntry{At: noon.Add(20 * time.Second), ID: "uac-on", Where: "here", Action: "undo", Outcome: "undone", Mode: "asked"})
		}
		return m.run(ctx, command, target)
	}
	r := one(t, Apply(ctx, run, Options{LogDir: env, Where: "here", Mode: ModeAlone, Alone: true, Now: noon}), "uac-on")
	if r.State != "left" || !strings.Contains(r.Detail, "you took whitehat's fix of it back on 2026-12-26") || strings.Contains(strings.Join(m.ran, ","), "uac-on") {
		t.Errorf("%s: %s, ran %v", r.State, r.Detail, m.ran)
	}

	// The same for what a finding's own fix changes.
	svc, _ := KindByID("service-disable")
	th := &thing{kind: svc, name: "Odd", answer: "bad:start type Auto"}
	LogFix(env, noon.Add(-time.Hour), "service-disable", "Odd", "here", "Auto", "fixed", "", ModeAlone, "")
	LogUndo(env, noon.Add(20*time.Second), "service-disable", "Odd", "here", "undone")
	if r := ApplyOne(ctx, th.run, "service-disable", "Odd", "here", Options{LogDir: env, Mode: ModeAlone, Now: noon}); r.State != "left" || len(th.ran) != 0 {
		t.Errorf("a service: %s: %s, ran %v", r.State, r.Detail, th.ran)
	}
	// Asked for in a run that began before the undo, it is made again, and by
	// the order of the log that ends the taking back.
	if r := ApplyOne(ctx, th.run, "service-disable", "Odd", "here", Options{LogDir: env, Mode: "asked", Now: noon}); r.State != "fixed" {
		t.Fatalf("asked for: %s: %s", r.State, r.Detail)
	}
	if _, ok := LoadUndone(env).Leaves(true, "here", "service-disable", "Odd"); ok {
		t.Error("made again after the undo, and still called taken back")
	}
}

// fwMachine is a pretend computer with a firewall for three network types.
type fwMachine struct {
	c      Control
	off    []string
	got    []string // the target each fix was given
	refuse bool
}

func (m *fwMachine) run(_ context.Context, command, target string) (string, error) {
	switch command {
	case m.c.Check:
		if len(m.off) == 0 {
			return "ok", nil
		}
		return "bad:off for " + strings.Join(m.off, ", "), nil
	case m.c.Fix:
		m.got, m.off = append(m.got, "all"), nil
		return "", nil
	case m.c.FixPart:
		m.got = append(m.got, target)
		if m.refuse {
			return "", errors.New("access denied")
		}
		var left []string
		for _, p := range m.off {
			if !strings.Contains(target, p) {
				left = append(left, p)
			}
		}
		m.off = left
		return "", nil
	case m.c.Undo:
		for _, p := range fwTypes {
			if strings.Contains(target, p) {
				m.off = append(m.off, p)
			}
		}
		return "", nil
	}
	return "ok", nil
}

// Taken back for one network type, the firewall of the others is still kept
// on: only what the owner put back stays off.
func TestFirewallTakenBackForOneNetwork(t *testing.T) {
	ctx := context.Background()
	env := t.TempDir()
	own(t, t.TempDir(), true, noon.Add(24*time.Hour))
	m := &fwMachine{c: control(t, "firewall-on"), off: []string{"Private"}}
	at := noon
	run := func(mode string) Result {
		t.Helper()
		at = at.Add(time.Hour)
		return one(t, Apply(ctx, m.run, Options{LogDir: env, Where: "here", Mode: mode, Alone: mode == ModeAlone, Now: at}), "firewall-on")
	}
	since := func() time.Time {
		w, _ := LoadUndone(env).Leaves(true, "here", "control", "firewall-on")
		return w
	}

	if r := run(ModeAlone); r.State != "fixed" || strings.Join(m.got, ",") != "all" {
		t.Fatalf("%s: %s, gave %v", r.State, r.Detail, m.got)
	}
	at = at.Add(time.Minute)
	if err := Undo(ctx, m.run, "firewall-on", Options{LogDir: env, Where: "here", Mode: "asked", Now: at}); err != nil || strings.Join(m.off, ",") != "Private" {
		t.Fatalf("undo: %v, off %v", err, m.off)
	}
	undone := at
	m.got = nil
	if r := run(ModeAlone); r.State != "left" || len(m.got) != 0 {
		t.Fatalf("only what was taken back is off: %s: %s, gave %v", r.State, r.Detail, m.got)
	}

	// Something switches it off for Public too.
	m.off, m.refuse = []string{"Private", "Public"}, true
	if r := run(ModeAlone); r.State != "failed" || !strings.HasPrefix(r.Detail, "off for Public; ") || !since().Equal(undone) {
		t.Errorf("a fix that failed: %s: %s, taken back %v", r.State, r.Detail, since())
	}
	m.refuse, m.got = false, nil
	r := run(ModeAlone)
	if r.State != "fixed" || strings.Join(m.got, ",") != "Public" || strings.Join(m.off, ",") != "Private" {
		t.Fatalf("%s: %s, gave %v, off %v", r.State, r.Detail, m.got, m.off)
	}
	if !strings.HasPrefix(r.Detail, "was: off for Public; what you took back stays as it is: off for Private") {
		t.Errorf("said %q", r.Detail)
	}
	if !since().Equal(undone) {
		t.Errorf("Private is taken back since %v, want %v", since(), undone)
	}
	m.got = nil
	if r := run(ModeAlone); r.State != "left" || len(m.got) != 0 {
		t.Errorf("the next run: %s: %s, gave %v", r.State, r.Detail, m.got)
	}

	// Asked for by a person, all of it is made again.
	if r := run("asked"); r.State != "fixed" || strings.Join(m.got, ",") != "all" || len(m.off) != 0 || !since().IsZero() {
		t.Errorf("asked for: %s: %s, gave %v, off %v, taken back %v", r.State, r.Detail, m.got, m.off, since())
	}
}

// Every control that is repaired in part can also be put back in part, and
// the names it goes by are those its check says.
func TestPartsBelongToAnUndo(t *testing.T) {
	n := 0
	for _, c := range Controls {
		if c.FixPart == "" && len(c.Parts) == 0 {
			continue
		}
		n++
		if c.FixPart == "" || len(c.Parts) < 2 || !c.UndoWas || !strings.Contains(c.FixPart, "WHITEHAT_TARGET") || strings.Contains(c.FixPart, "-All") {
			t.Errorf("%s: parts %v, fixed with %q", c.ID, c.Parts, c.FixPart)
		}
		if got := c.beyond("off for Private, Public", "off for Private"); len(got) != 1 || got[0] != "Public" {
			t.Errorf("%s: beyond what was taken back: %v", c.ID, got)
		}
		if got := c.beyond("off for Private", ""); got != nil {
			t.Errorf("%s: with no word of how it was: %v", c.ID, got)
		}
	}
	if n != 2 {
		t.Errorf("%d controls with parts", n)
	}
}

// It is one computer under every name and for every environment folder: the
// last thing done to a protection is what another computer is told.
func TestTakenHereIsAboutTheComputer(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	own(t, t.TempDir(), true, noon)
	log := func(env string, min int, id, where, action, outcome, mode string, local bool) {
		appendLog(env, logEntry{At: noon.Add(time.Duration(min-60) * time.Minute), ID: id, Where: where, Action: action, Outcome: outcome, Mode: mode, Local: local})
	}
	// Taken back under one name, made again under another, in another folder.
	log(a, 1, "smb1-off", "old-name", "undo", "undone", "asked", true)
	log(b, 2, "smb1-off", "", "fix", "fixed", "asked", true)
	// The other way round.
	log(a, 1, "guest-off", "here", "fix", "fixed", ModeAlone, true)
	log(b, 2, "guest-off", "", "undo", "undone", "asked", true)
	// A fix on another host, over SSH, says nothing about this one.
	log(a, 1, "uac-on", "here", "undo", "undone", "asked", true)
	log(a, 2, "uac-on", "there", "fix", "fixed", "asked", false)
	got := TakenHere()
	if len(got) != 2 || got[0].Target != "guest-off" || got[1].Target != "uac-on" {
		t.Errorf("told: %+v", got)
	}
}

// Undone here, a fix on another host under its own name still stands.
func TestUndoHereKeepsOthersFixes(t *testing.T) {
	env := t.TempDir()
	own(t, t.TempDir(), true, noon)
	appendLog(env, logEntry{At: noon.Add(-2 * time.Hour), ID: "smb1-off", Where: "there", Action: "fix", Outcome: "fixed", Mode: "asked"})
	appendLog(env, logEntry{At: noon.Add(-time.Hour), ID: "smb1-off", Action: "undo", Outcome: "undone", Mode: "asked", Local: true})
	if m := Fixes(env, time.Time{}); len(m) != 1 || m[0].Host != "there" {
		t.Errorf("what stands: %+v", m)
	}
}

// An undo that did not work changed nothing: the finding is still fixed.
func TestSettledAfterAnUndoThatFailed(t *testing.T) {
	env := t.TempDir()
	own(t, t.TempDir(), true, noon)
	LogFix(env, noon.Add(-2*time.Hour), "service-disable", "Odd", "here", "Auto", "fixed", "", "asked", "")
	LogUndo(env, noon.Add(-time.Hour), "service-disable", "Odd", "here", "undo failed")
	if at, ok := Settled(env, "here", "service-disable", "Odd", noon.Add(-3*time.Hour)); !ok || !at.Equal(noon.Add(-2*time.Hour)) {
		t.Errorf("settled %v at %v", ok, at)
	}
	LogUndo(env, noon, "service-disable", "Odd", "here", "undone")
	if _, ok := Settled(env, "here", "service-disable", "Odd", noon.Add(-3*time.Hour)); ok {
		t.Error("undone, and still called fixed")
	}
}

// The page does not say that a protection stays off because of a line that
// whitehat's own runs do not go by. What runs as the person has only the
// environment folder's log.
func TestAForgedUndoIsNotShown(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	own(t, admin, true, noon)
	appendLog(env, logEntry{At: noon.Add(-2 * time.Hour), ID: "firewall-on", Where: "here", Action: "fix", Outcome: "fixed", Mode: ModeAlone})
	line := func(id, target string) string {
		return `{"at":"2026-12-26T11:00:00Z","control":"` + id + `","target":"` + target + `","host":"here","action":"undo","outcome":"undone","mode":"asked"}` + "\n"
	}
	if err := os.WriteFile(filepath.Join(env, LogName), []byte(line("firewall-on", "")+line("own-code", "x")), 0o640); err != nil {
		t.Fatal(err)
	}
	was := NativeAsYou
	defer func() { NativeAsYou = was }()
	NativeAsYou = func(kind string) bool { return kind == "own-code" }
	Elevated = func() bool { return false } // the page
	if _, ok := LoadUndone(env).At(true, "here", "control", "firewall-on"); ok {
		t.Error("a forged undo is shown")
	}
	if _, ok := LoadUndone(env).At(true, "here", "own-code", "x"); !ok {
		t.Error("an undo made as the person is not shown")
	}
	// A system with no folder for administrators has one log.
	OwnDir = func() string { return "" }
	if _, ok := LoadUndone(env).At(true, "here", "control", "firewall-on"); !ok {
		t.Error("with only one log, it is not gone by")
	}
}

// A block made under another name of this computer is the same block.
func TestBlockUnderAnotherName(t *testing.T) {
	env := t.TempDir()
	own(t, t.TempDir(), true, noon)
	const a = "11.2.3.4"
	LogBlock(env, noon.Add(-3*time.Hour), a, "", "", ModeAlone, noon.Add(time.Hour))
	LogUnblocked(env, noon.Add(-2*time.Hour), a, "here")
	if len(Blocks(env)) != 0 || len(Fixes(env, time.Time{})) != 0 {
		t.Errorf("taken off, and it stands: %v", Blocks(env))
	}
	if _, ok := LoadUndone(env).Leaves(true, "here", BlockKind, a); !ok {
		t.Error("taken off, and the watch may block it again")
	}
	LogBlock(env, noon.Add(-time.Hour), a, "", "", "asked", noon)
	LogBlockEnded(env, noon, a, "here")
	if len(Blocks(env)) != 0 || len(Fixes(env, time.Time{})) != 0 {
		t.Errorf("ended, and it stands: %v", Blocks(env))
	}
	// A block the log does not have at all is logged under the name given.
	LogUnblocked(env, noon, "11.2.3.5", "here")
	if _, ok := LoadUndone(env).Leaves(true, "here", BlockKind, "11.2.3.5"); !ok {
		t.Error("the taking off of a block the log did not know is not in it")
	}
}

// One run with administrator rights at a time changes this computer. Another
// one waits, but a protection is not left off when the wait is over.
func TestHold(t *testing.T) {
	was := ownLock
	defer func() { ownLock = was }()
	admin := t.TempDir()
	own(t, admin, true, noon)
	held, asked, released := 2, 0, 0
	ownLock = func(path string) (func(), error) {
		if path != filepath.Join(admin, holdName) {
			t.Errorf("locked %s", path)
		}
		if asked++; asked <= held {
			return nil, admindir.ErrHeld
		}
		return func() { released++ }, nil
	}
	Hold(context.Background())()
	if asked != 3 || released != 1 {
		t.Errorf("asked %d times, released %d", asked, released)
	}
	// Told to stop, it does not wait on.
	held, asked = 1000, 0
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	Hold(ctx)()
	if asked != 1 {
		t.Errorf("asked %d times after it was told to stop", asked)
	}
	// A lock that cannot be made keeps nothing back.
	ownLock = func(string) (func(), error) { asked++; return nil, errors.New("disk full") }
	asked = 0
	Hold(context.Background())()
	if asked != 1 {
		t.Errorf("asked %d times for a lock that cannot be made", asked)
	}
	// Without administrator rights there is nothing to keep apart.
	Elevated = func() bool { return false }
	asked = 0
	Hold(context.Background())()
	if asked != 0 {
		t.Error("a run without administrator rights took the lock")
	}
}
