package remediate

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// What was taken back on this computer is told to the whitehat of another one
// that looks after it: only that, only from the log administrators can write,
// and only while nobody asked for the fix again.
func TestTakenHere(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	own(t, admin, true, now)
	run := func(context.Context, string, string) (string, error) { return "", nil }
	opt := func(min int, away bool, where string) Options {
		return Options{LogDir: env, Mode: "asked", Now: now.Add(time.Duration(min-60) * time.Minute), Where: where, Away: away}
	}
	fixed := func(min int, id, target, where string) {
		appendLog(env, logEntry{At: opt(min, false, "").Now, ID: id, Target: target, Where: where, Was: "Auto", Action: "fix", Outcome: "fixed", Mode: ModeAlone, Local: where == "here"})
	}
	ctx := context.Background()
	fixed(1, "smb1-off", "", "here")
	fixed(1, "guest-off", "", "here")
	fixed(1, "smb1-off", "", "there")
	fixed(1, "service-disable", "Odd Service", "here")
	fixed(1, "block-address", "11.2.3.4", "here")
	if got := TakenHere(); len(got) != 0 {
		t.Errorf("nothing was taken back: %+v", got)
	}
	for _, err := range []error{
		Undo(ctx, run, "smb1-off", opt(2, false, "here")),
		Undo(ctx, run, "guest-off", opt(2, false, "here")),
		Undo(ctx, run, "smb1-off", opt(3, true, "there")), // on another host, over SSH: not this computer's
		UndoOne(ctx, run, "service-disable", "Odd Service", "here", opt(4, false, "here")),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	LogUndo(env, opt(5, false, "").Now, "block-address", "11.2.3.4", "here", "undone")
	fixed(6, "guest-off", "", "here") // made again since

	var b bytes.Buffer
	WriteTaken(&b, TakenHere())
	got := ReadTaken("a greeting of that computer\r\n" + strings.ReplaceAll(b.String(), "\n", "\r\n"))
	if len(got) != 2 || strings.Contains(b.String(), "11.2.3.4") {
		t.Fatalf("read back: %+v from\n%s", got, b.String())
	}
	for kind, target := range map[string]string{"control": "smb1-off", "service-disable": "Odd Service"} {
		if at, ok := WasTaken(got, kind, target); !ok || at.After(now) {
			t.Errorf("%s %s is not told: %+v", kind, target, got)
		}
	}
	if _, ok := WasTaken(got, "control", "guest-off"); ok {
		t.Error("a fix that was made again is called taken back")
	}

	// A log others can write is not passed on.
	OwnProblem = func(string) string { return "everyone may change it" }
	if got := TakenHere(); len(got) != 0 {
		t.Errorf("told from a log others can write: %+v", got)
	}
}

// The answer is another computer's word: what is no fix of whitehat's, or has
// not happened yet, is dropped, and it never grows without end.
func TestReadTaken(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	own(t, t.TempDir(), true, now)
	at := `"at":"2026-12-26T11:00:00Z"}`
	for _, line := range []string{
		"", "flag provided but not defined: -taken-back", takenMark, takenMark + "x", takenMark + "{}",
		`{"kind":"control","target":"smb1-off",` + at,
		takenMark + `{"kind":"control","target":"no-such-thing",` + at,
		takenMark + `{"kind":"no-such-kind","target":"x",` + at,
		takenMark + `{"kind":"service-disable","target":"x'; calc",` + at,
		takenMark + `{"kind":"control","target":"smb1-off"}`,
		takenMark + `{"kind":"control","target":"smb1-off","at":"2027-12-26T11:00:00Z"}`,
	} {
		if got := ReadTaken(line); len(got) != 0 {
			t.Errorf("%q: %+v", line, got)
		}
	}
	good := takenMark + `{"kind":"control","target":"smb1-off",` + at + "\n"
	if got := ReadTaken(strings.Repeat(good, 3*takenMost)); len(got) != takenMost {
		t.Errorf("%d entries", len(got))
	}
}

// Fix this, pressed here for the other host after it was taken back there,
// asks for the fix again; what whitehat does by itself does not.
func TestStillTaken(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	own(t, t.TempDir(), true, now)
	list := []Taken{{"control", "smb1-off", now.Add(-time.Hour)}, {"service-disable", "Odd", now.Add(-time.Hour)}}
	log := func(at time.Time, id, target, where, mode string) {
		appendLog(env, logEntry{At: at, ID: id, Target: target, Where: where, Action: "fix", Outcome: "fixed", Mode: mode})
	}
	log(now.Add(-2*time.Hour), "smb1-off", "", "there", "asked")
	log(now, "smb1-off", "", "there", ModeAlone)
	log(now, "smb1-off", "", "elsewhere", "asked")
	if got := StillTaken(env, "there", list); len(got) != 2 {
		t.Errorf("nobody asked again: %+v", got)
	}
	log(now, "smb1-off", "", "there", "asked")
	if got := StillTaken(env, "there", list); len(got) != 1 || got[0].Kind != "service-disable" {
		t.Errorf("asked again: %+v", got)
	}
	log(now, "service-disable", "Odd", "there", "asked")
	if got := StillTaken(env, "there", list); len(got) != 0 {
		t.Errorf("both asked again: %+v", got)
	}
}

// The question runs in the PowerShell every Windows has, and an older
// whitehat, or none, answers nothing.
func TestRemoteTaken(t *testing.T) {
	for _, word := range []string{"$env:ProgramFiles", "Set-", "Remove-", "New-Item"} {
		if strings.Contains(RemoteTaken, word) {
			t.Errorf("RemoteTaken contains %q", word)
		}
	}
	const from = `Join-Path $pf 'whitehat\whitehat.exe'`
	if strings.Count(RemoteTaken, from) != 1 {
		t.Fatal("the test no longer finds where the program is named")
	}
	// Not ThisOS: the tests of this package set that to Windows everywhere.
	if runtime.GOOS != "windows" {
		t.Skip("runs in Windows PowerShell")
	}
	own(t, t.TempDir(), true, time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC))
	ask := func(program string) []Taken {
		t.Helper()
		out, err := Local(context.Background(), strings.Replace(RemoteTaken, from, "'"+program+"'", 1), "")
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return ReadTaken(out)
	}
	dir := t.TempDir()
	stand := filepath.Join(dir, "whitehat.cmd")
	line := takenMark + `{"kind":"control","target":"smb1-off","at":"2026-12-26T11:00:00Z"}`
	write := func(lines ...string) {
		if err := os.WriteFile(stand, []byte("@echo off\r\n"+strings.Join(lines, "\r\n")+"\r\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write(`if not "%*"=="fix -taken-back" exit /b 3`, "echo "+line, "echo noise 1>&2", "exit /b 0")
	if got := ask(stand); len(got) != 1 || got[0].Target != "smb1-off" {
		t.Errorf("answer: %+v", got)
	}
	write("echo "+line, "echo flag provided but not defined: -taken-back 1>&2", "exit /b 2")
	if got := ask(stand); len(got) != 0 {
		t.Errorf("a program that failed was believed: %+v", got)
	}
	if got := ask(filepath.Join(dir, "none.exe")); len(got) != 0 {
		t.Errorf("no program there: %+v", got)
	}
}
