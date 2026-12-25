//go:build windows

package main

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

const testDest = `C:\Program Files\whitehat`

// world stands in for the computer: running programs, and files that cannot
// be removed while a program runs from them.
type world struct {
	procs    []proc
	stubborn map[int]bool    // programs that do not end
	locked   map[string]bool // files something else holds open
	files    map[string]bool
	asked    []int // every number a stop was asked for
	tried    []string
	listErr  error
}

func (w *world) install(t *testing.T) {
	t.Helper()
	oldList, oldStop, oldRemove, oldPause := listProcs, stopProcs, removeFile, pause
	t.Cleanup(func() { listProcs, stopProcs, removeFile, pause = oldList, oldStop, oldRemove, oldPause })
	listProcs = func() ([]proc, error) {
		if w.listErr != nil {
			return nil, w.listErr
		}
		return append([]proc(nil), w.procs...), nil
	}
	stopProcs = func(pids []int, dest string) error {
		if dest != testDest {
			t.Errorf("stop asked for the folder %q", dest)
		}
		w.asked = append(w.asked, pids...)
		var keep []proc
		for _, p := range w.procs {
			hit := false
			for _, id := range pids {
				hit = hit || id == p.PID
			}
			if !hit || w.stubborn[p.PID] {
				keep = append(keep, p)
			}
		}
		w.procs = keep
		return nil
	}
	removeFile = func(path string) error {
		w.tried = append(w.tried, path)
		if !w.files[path] {
			return os.ErrNotExist
		}
		if w.locked[path] {
			return errors.New("Access is denied.")
		}
		for _, p := range w.procs {
			if strings.EqualFold(p.Path, path) {
				return errors.New("Access is denied.")
			}
		}
		delete(w.files, path)
		return nil
	}
	pause = func(time.Duration) {}
}

func (w *world) askedFor(pid int) bool {
	for _, id := range w.asked {
		if id == pid {
			return true
		}
	}
	return false
}

var (
	testExe   = testDest + `\whitehat.exe`
	testOsq   = testDest + `\osqueryi.exe`
	testSetup = testDest + `\whitehat-setup.exe`
)

func testFiles() map[string]bool { return map[string]bool{testExe: true, testOsq: true} }

func TestRemoveWithThePageOpen(t *testing.T) {
	w := &world{files: testFiles(), procs: []proc{
		{PID: 10, Path: testExe, Cmd: `"` + testExe + `" ui`},
		{PID: 11, Path: testExe, Cmd: `"` + testExe + `" icon`},
		{PID: 12, Path: testExe, Cmd: `"` + testExe + `" watch -env C:\Users\a\whitehat`},
		{PID: 13, Path: testOsq, Cmd: testOsq + ` --json`},
		{PID: 99, Path: testSetup, Cmd: testSetup + ` -uninstall`},
	}}
	w.install(t)
	dropped := 0
	var out strings.Builder
	err := removeProgram(&out, testDest, []string{testOsq, testExe}, 99, testSetup, func() { dropped++ })
	if err != nil {
		t.Fatalf("removal failed: %v\n%s", err, out.String())
	}
	if len(w.files) != 0 {
		t.Errorf("files left: %v", w.files)
	}
	if dropped != 1 {
		t.Errorf("tasks removed %d times, want once", dropped)
	}
	if len(w.procs) != 1 || w.procs[0].PID != 99 {
		t.Errorf("programs still running: %+v (only the setup program itself may be)", w.procs)
	}
	if w.askedFor(99) {
		t.Error("the setup program asked to stop itself")
	}
	for _, want := range []string{"closed            the whitehat page", "the whitehat shield by the clock", "the live watch", "osqueryi.exe"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "NOT") || strings.Contains(out.String(), "still open") {
		t.Errorf("output speaks of something left:\n%s", out.String())
	}
}

func TestRemoveWhenThePageWillNotClose(t *testing.T) {
	w := &world{files: testFiles(), stubborn: map[int]bool{10: true}, procs: []proc{
		{PID: 10, Path: testExe, Cmd: `"` + testExe + `" ui`},
		{PID: 12, Path: testExe, Cmd: `"` + testExe + `" watch`},
	}}
	w.install(t)
	dropped := 0
	var out strings.Builder
	err := removeProgram(&out, testDest, []string{testOsq, testExe}, 99, testSetup, func() { dropped++ })
	if err == nil {
		t.Fatalf("removal reported as done with the page still open:\n%s", out.String())
	}
	if dropped != 0 {
		t.Error("the scheduled tasks were removed although whitehat stays")
	}
	if len(w.tried) != 0 || len(w.files) != 2 {
		t.Errorf("files were touched: tried %v, left %v", w.tried, w.files)
	}
	s := out.String()
	for _, want := range []string{"still open        the whitehat page", "Nothing was removed", "Close the whitehat page", "run the removal again", "closed            the live watch"} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "closed            the whitehat page") {
		t.Errorf("the page is called closed:\n%s", s)
	}
	if !strings.Contains(err.Error(), "not removed") {
		t.Errorf("error %q does not say that whitehat was not removed", err)
	}
}

func TestRemoveLeavesOtherProgramsAlone(t *testing.T) {
	others := []proc{
		{PID: 20, Path: `D:\tools\whitehat.exe`, Cmd: `D:\tools\whitehat.exe ui`},
		{PID: 21, Path: `C:\Program Files\whitehat-other\whitehat.exe`, Cmd: `whitehat.exe ui`},
		{PID: 22, Path: `C:\Program Files\whitehat`, Cmd: `whitehat`},
		{PID: 23, Path: `C:\Program Files (x86)\whitehat\whitehat.exe`, Cmd: `whitehat.exe watch`},
		{PID: 24, Path: `C:\Windows\System32\cmd.exe`, Cmd: `cmd /c "` + testExe + `" ui`},
		{PID: 99, Path: testSetup, Cmd: testSetup + ` -uninstall`},
		{PID: 98, Path: `c:\program files\WHITEHAT\whitehat-setup.exe`, Cmd: `whitehat-setup.exe -uninstall`},
	}
	w := &world{files: testFiles(), procs: append([]proc{{PID: 10, Path: `c:\program files\WHITEHAT\whitehat.exe`, Cmd: `whitehat.exe ui`}}, others...)}
	w.install(t)
	var out strings.Builder
	if err := removeProgram(&out, testDest, []string{testOsq, testExe}, 99, testSetup, func() {}); err != nil {
		t.Fatalf("removal failed: %v\n%s", err, out.String())
	}
	if !w.askedFor(10) {
		t.Error("the page in the install folder was not stopped")
	}
	for _, p := range others {
		if w.askedFor(p.PID) {
			t.Errorf("asked to stop %d (%s), which is not whitehat's own", p.PID, p.Path)
		}
	}
	if len(w.procs) != len(others) {
		t.Errorf("running afterwards: %+v", w.procs)
	}
}

func TestRemoveWhenAFileStays(t *testing.T) {
	w := &world{files: testFiles(), locked: map[string]bool{testOsq: true}}
	w.install(t)
	dropped := 0
	var out strings.Builder
	err := removeProgram(&out, testDest, []string{testOsq, testExe}, 99, testSetup, func() { dropped++ })
	if err == nil {
		t.Fatalf("removal reported as done with a file left:\n%s", out.String())
	}
	if !w.files[testExe] {
		t.Error("whitehat.exe was removed although an earlier file stayed")
	}
	if dropped != 1 {
		t.Errorf("tasks removed %d times, want once", dropped)
	}
	s := out.String()
	for _, want := range []string{"NOT removed       " + testOsq, "whitehat was not removed", "run the removal again", "restart the computer"} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q:\n%s", want, s)
		}
	}
	if !strings.Contains(err.Error(), "osqueryi.exe") {
		t.Errorf("error %q does not name the file", err)
	}
}

// A list that cannot be made does not stop the removal; a file in use still does.
func TestRemoveWithoutAList(t *testing.T) {
	w := &world{files: testFiles(), listErr: errors.New("no answer")}
	w.install(t)
	var out strings.Builder
	if err := removeProgram(&out, testDest, []string{testOsq, testExe}, 99, testSetup, func() {}); err != nil {
		t.Fatalf("removal failed: %v\n%s", err, out.String())
	}
	if len(w.files) != 0 || len(w.asked) != 0 {
		t.Errorf("files left %v, stops asked %v", w.files, w.asked)
	}
	if !strings.Contains(out.String(), "could not see which whitehat programs are open") {
		t.Errorf("output does not say the list failed:\n%s", out.String())
	}
}

func TestParseProcs(t *testing.T) {
	got := parseProcs("4321|C:\\Program Files\\whitehat\\whitehat.exe|\"C:\\Program Files\\whitehat\\whitehat.exe\" ui -x a|b\r\n\r\nnonsense\r\n0|C:\\x.exe|x\r\n77|C:\\Windows\\System32\\svchost.exe|\r\n")
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].PID != 4321 || got[0].Path != testExe || got[0].Cmd != `"`+testExe+`" ui -x a|b` {
		t.Errorf("first: %+v", got[0])
	}
	if got[1].PID != 77 || got[1].Cmd != "" {
		t.Errorf("second: %+v", got[1])
	}
}

func TestWhat(t *testing.T) {
	for cmd, want := range map[string]string{
		`"` + testExe + `" ui`:             "the whitehat page",
		`"` + testExe + `" ui -port 47600`: "the whitehat page",
		`"` + testExe + `" icon`:           "the whitehat shield by the clock",
		`"` + testExe + `" watch -env x`:   "the live watch",
		`"` + testExe + `" fix -id 3`:      "a Fix this window",
		`"` + testExe + `" agent -news`:    "a whitehat program (whitehat.exe)",
	} {
		if got := what(proc{Path: testExe, Cmd: cmd}); got != want {
			t.Errorf("what(%s) = %q, want %q", cmd, got, want)
		}
	}
	if got := what(proc{Path: testOsq, Cmd: "ui"}); !strings.Contains(got, "osqueryi.exe") {
		t.Errorf("osquery is called %q", got)
	}
}
