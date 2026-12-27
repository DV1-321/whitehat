package remediate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// What the owner took back stays taken back until somebody asks for that very
// fix again; an undo that failed took nothing back.
func TestUndone(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	own(t, admin, true, now)
	hour := func(h int) time.Time { return now.Add(time.Duration(h-12) * time.Hour) }
	fixed := func(h int, id, outcome, mode string) {
		appendLog(env, logEntry{At: hour(h), ID: id, Where: "here", Action: "fix", Outcome: outcome, Detail: "was: off for Public; on now", Mode: mode})
	}
	undo := func(h int, id, where, outcome string) {
		appendLog(env, logEntry{At: hour(h), ID: id, Where: where, Action: "undo", Outcome: outcome, Mode: "asked"})
	}
	at := func(id string) (time.Time, bool) { return LoadUndone(env).Leaves(true, "here", "control", id) }

	fixed(1, "firewall-on", "fixed", ModeAlone)
	if _, ok := at("firewall-on"); ok {
		t.Error("a fix that stands was called taken back")
	}
	undo(2, "firewall-on", "here", "undo failed")
	if _, ok := at("firewall-on"); ok {
		t.Error("an undo that failed was called a taken-back fix")
	}
	// It still stands, and it can be tried again.
	if m := Fixes(env, time.Time{}); len(m) != 1 || !m[0].Proven || m[0].ID() == "" {
		t.Errorf("after an undo that failed the fix no longer stands: %+v", m)
	}
	if !lastFixed(env, "firewall-on", "here") || lastWas(env, "firewall-on", "here") != "off for Public" {
		t.Error("after an undo that failed it cannot be undone again")
	}
	// Neither does a press that found it already done take that away.
	fixed(3, "firewall-on", "already", "asked")
	if !lastFixed(env, "firewall-on", "here") || lastWas(env, "firewall-on", "here") != "off for Public" {
		t.Error("a press that changed nothing took away the undo of the fix before it")
	}

	undo(4, "firewall-on", "here", "undone")
	if when, ok := at("firewall-on"); !ok || !when.Equal(hour(4)) {
		t.Errorf("taken back: %v %v", when, ok)
	}
	if len(Fixes(env, time.Time{})) != 0 {
		t.Error("a fix that was taken back still stands")
	}
	if _, ok := LoadUndone(env).Leaves(false, "there", "control", "firewall-on"); ok {
		t.Error("taken back on one host counts for another")
	}
	if _, ok := at("uac-on"); ok {
		t.Error("a protection nobody touched is called taken back")
	}
	// Asked for again, whatever came of it: whitehat may keep it right again.
	for h, outcome := range map[int]string{5: "fixed", 7: "failed", 9: "already"} {
		fixed(h, "firewall-on", outcome, "asked")
		if _, ok := at("firewall-on"); ok {
			t.Errorf("asked for again (%s), and still called taken back", outcome)
		}
		os.Remove(ownLog(env))
		fixed(1, "firewall-on", "fixed", ModeAlone)
		undo(4, "firewall-on", "here", "undone")
	}

	// An older log's undo names no host: it is about this computer.
	undo(6, "uac-on", "", "undone")
	if _, ok := at("uac-on"); !ok {
		t.Error("an undo that names no host does not count on this computer")
	}
	if _, ok := LoadUndone(env).Leaves(false, "there", "control", "uac-on"); ok {
		t.Error("an undo that names no host counts for another one")
	}
	if _, ok := LoadUndone(env).At(true, "here", "control", "uac-on"); !ok {
		t.Error("an undo that names no host is not shown")
	}
}

// A program running as the owner can write the environment folder's log. A
// run with administrator rights does not leave a protection of this computer
// off on the word of that log.
func TestAForgedUndoKeepsNothingOff(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	own(t, admin, true, now)
	appendLog(env, logEntry{At: now.Add(-2 * time.Hour), ID: "firewall-on", Where: "here", Action: "fix", Outcome: "fixed", Mode: ModeAlone})
	forged := `{"at":"2026-12-26T11:00:00Z","control":"firewall-on","host":"here","action":"undo","outcome":"undone","mode":"asked"}` + "\n" +
		`{"at":"2026-12-26T11:00:00Z","control":"service-disable","target":"Odd","host":"there","action":"undo","outcome":"undone","mode":"asked"}` + "\n"
	if err := os.WriteFile(filepath.Join(env, LogName), []byte(forged), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, ok := LoadUndone(env).Leaves(true, "here", "control", "firewall-on"); ok {
		t.Error("a forged undo keeps a protection of this computer off")
	}
	// What is done on another host, over the owner's own SSH access, is logged
	// there, and so is its undo.
	if _, ok := LoadUndone(env).Leaves(false, "there", "service-disable", "Odd"); !ok {
		t.Error("an undo on another host is not kept to")
	}
	// A fix only that folder knows cannot be proven.
	os.WriteFile(filepath.Join(env, LogName), []byte(`{"at":"2026-12-26T11:30:00Z","control":"uac-on","host":"here","action":"fix","outcome":"fixed","mode":"asked"}`+"\n"), 0o640)
	for _, m := range Fixes(env, time.Time{}) {
		if m.Proven != (m.Target == "firewall-on") {
			t.Errorf("proven: %+v", m)
		}
	}
}

// Two fixes never share a name, and one keeps its name from press to press.
func TestMadeID(t *testing.T) {
	a := Made{Host: "here", Kind: "control", Target: "uac-on"}
	b := Made{Host: "here", Kind: "control", Target: "uac-on", At: time.Now(), Alone: true}
	if a.ID() != b.ID() || len(a.ID()) != 16 {
		t.Errorf("%q %q", a.ID(), b.ID())
	}
	for _, m := range []Made{{Host: "there", Kind: "control", Target: "uac-on"}, {Host: "here", Kind: "control", Target: "uac-prompt"}, {Host: "here", Kind: "task-disable", Target: "uac-on"}} {
		if m.ID() == a.ID() {
			t.Errorf("%+v has the name of another fix", m)
		}
	}
}

// An undo whose command fails is said and logged, and the same press works
// the next time.
func TestUndoAgainAfterItFailed(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	own(t, admin, true, now)
	opt := Options{LogDir: env, Mode: "asked", Now: now, Where: "here"}
	appendLog(env, logEntry{At: now.Add(-time.Hour), ID: "smb1-off", Where: "here", Action: "fix", Outcome: "fixed", Mode: ModeAlone})
	fail := true
	run := func(context.Context, string, string) (string, error) {
		if fail {
			return "", errors.New("the window was closed")
		}
		return "", nil
	}
	if err := Undo(context.Background(), run, "smb1-off", opt); err == nil {
		t.Fatal("a failed undo was not said")
	}
	fail, opt.Now = false, now.Add(time.Minute)
	if err := Undo(context.Background(), run, "smb1-off", opt); err != nil {
		t.Errorf("a second try: %v", err)
	}
	if _, ok := LoadUndone(env).Leaves(true, "here", "control", "smb1-off"); !ok {
		t.Error("taken back at the second try, and not kept to")
	}
}

// A block that ended because its time was up no longer stands, and nobody took
// it back. When it ends is said by the log administrators can write.
func TestBlockEnds(t *testing.T) {
	old := NativeTitle
	defer func() { NativeTitle = old }()
	NativeTitle = func(kind, target string) (string, bool) { return "Block " + target, kind == BlockKind }
	env, admin := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	own(t, admin, true, now)
	const a = "11.2.3.4"
	taken := func() bool { _, ok := LoadUndone(env).Leaves(true, "here", BlockKind, a); return ok }

	ends := func(want time.Time) bool { at, ok := Blocks(env)[a]; return ok && at.Equal(want) }

	if len(Blocks(env)) != 0 {
		t.Error("a log that knows no block names one")
	}
	LogBlock(env, now.Add(-7*24*time.Hour), a, "here", "on a list", ModeAlone, now)
	m := Fixes(env, time.Time{})
	if len(m) != 1 || !m[0].Alone || !m[0].Proven || !m[0].Until.Equal(now) || m[0].Kind != BlockKind || m[0].Target != a {
		t.Fatalf("a block in the log: %+v", m)
	}
	if !ends(now) {
		t.Errorf("it stands and ends at its time: %v", Blocks(env))
	}
	// What a program running as the owner writes does not bring it forward.
	elevatedWas := Elevated
	Elevated = func() bool { return false }
	LogBlock(env, now.Add(-time.Hour), a, "here", "", "asked", now.Add(-30*time.Minute))
	Elevated = elevatedWas
	if !ends(now) {
		t.Error("the log in the environment folder brought its end forward")
	}

	LogBlockEnded(env, now, a, "here")
	if taken() || len(Blocks(env)) != 0 {
		t.Error("a block whose time was up is called taken back, or still stands")
	}
	if m := Fixes(env, time.Time{}); len(m) != 0 {
		t.Errorf("it still stands: %+v", m)
	}
	if got := TakenHere(); len(got) != 0 {
		t.Errorf("another computer is told: %+v", got)
	}

	LogBlock(env, now.Add(time.Minute), a, "here", "", "asked", time.Time{})
	if !ends(time.Time{}) {
		t.Error("a block until undone ends by itself")
	}
	LogUndo(env, now.Add(2*time.Minute), BlockKind, a, "here", "undone")
	if !taken() || len(Blocks(env)) != 0 {
		t.Error("a block that was taken off is not called taken back, or still stands")
	}
	if got := TakenHere(); len(got) != 0 {
		t.Errorf("an address is told to another computer: %+v", got)
	}
}
