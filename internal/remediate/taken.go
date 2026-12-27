package remediate

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Two computers that look after each other.
//
// With remote_fixes: alone a whitehat also puts right what is wrong on another
// computer. It cannot know from its own log that the owner took a fix back
// there, at that computer. So before it makes a fix there by itself it asks
// the whitehat installed there ("whitehat fix -taken-back", which only reads),
// and leaves alone what that one names. Only what was taken back on that
// computer itself, in a run with administrator rights, is named: it comes from
// the log only administrators can write, checked there as for its own runs. The
// problem stays on the list of both computers, and a person's press on either
// still makes the fix.

// Taken is a fix that was taken back on the computer that says so.
type Taken struct {
	Kind   string    `json:"kind"`
	Target string    `json:"target"`
	At     time.Time `json:"at"`
}

const (
	takenMark = "whitehat-taken-back: "
	takenMost = 500 // more than any computer has
)

// TakenHere lists the fixes of this computer that were taken back on it and
// not asked for again since, for every environment folder it has a log of:
// those another computer could make here over SSH.
func TakenHere() []Taken {
	dir := OwnDir()
	if dir == "" {
		return nil
	}
	files, _ := filepath.Glob(filepath.Join(dir, "remediation-log*.jsonl"))
	var rows []logRow
	for _, f := range files {
		if OwnProblem(f) != "" {
			continue
		}
		if b, err := os.ReadFile(f); err == nil {
			rows = append(rows, logRows(b)...)
		}
	}
	// It is one computer, whatever a run called it and whichever folder it was
	// for: the last thing done to a protection counts, over all of them.
	last := map[string]logEntry{}
	for _, line := range strings.Split(string(oldestFirst(rows)), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.Local && (e.Action == "fix" || e.Action == "undo") && e.decides() {
			last[logKey("", e.ID, e.Target)] = e
		}
	}
	var out []Taken
	for _, e := range last {
		if !e.tookBack() {
			continue
		}
		t := Taken{Kind: e.ID, Target: e.Target, At: e.At}
		if t.Target == "" {
			t.Kind, t.Target = "control", e.ID
		}
		// What whitehat does with its own code (a port, an address, the
		// router) it does only on the computer itself: nobody asks for it.
		if _, _, err := Describe(t.Kind, t.Target); err == nil {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind+"\x00"+out[i].Target < out[j].Kind+"\x00"+out[j].Target })
	return out
}

// WriteTaken prints list for the whitehat that asked, one line each.
func WriteTaken(w io.Writer, list []Taken) {
	for _, t := range list {
		b, _ := json.Marshal(t)
		fmt.Fprintln(w, takenMark+string(b))
	}
}

// RemoteTaken runs on the other host in PowerShell and changes nothing there.
// whitehat.exe is looked for under Program Files as that computer's registry
// names it, as the collection over SSH does (internal/recheck). A host without
// whitehat, or with one that does not know the question, answers nothing.
const RemoteTaken = `$cv = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion'; $pf = [Microsoft.Win32.Registry]::GetValue($cv, 'ProgramW6432Dir', $null); if (-not $pf) { $pf = [Microsoft.Win32.Registry]::GetValue($cv, 'ProgramFilesDir', $null) }; ` +
	`if (-not $pf) { exit 0 }; $wh = Join-Path $pf 'whitehat\whitehat.exe'; if (-not (Test-Path -LiteralPath $wh)) { exit 0 }; ` +
	`$i = New-Object Diagnostics.ProcessStartInfo; $i.FileName = $wh; $i.Arguments = 'fix -taken-back'; ` +
	`$i.UseShellExecute = $false; $i.CreateNoWindow = $true; $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true; ` +
	`$c = [Diagnostics.Process]::Start($i); $e = $c.StandardError.ReadToEndAsync(); $o = $c.StandardOutput.ReadToEnd(); $c.WaitForExit(); ` +
	`if ($c.ExitCode -eq 0) { $o }; exit 0`

// ReadTaken reads that answer. It is another computer's word: a line that
// names no fix whitehat knows, or a time that has not been, is dropped.
func ReadTaken(answer string) []Taken {
	var out []Taken
	limit := logClock().Add(ahead)
	for _, line := range strings.Split(answer, "\n") {
		s, ok := strings.CutPrefix(strings.TrimSpace(line), takenMark)
		if !ok || len(out) >= takenMost {
			continue
		}
		var t Taken
		if json.Unmarshal([]byte(s), &t) != nil || t.At.IsZero() || t.At.After(limit) {
			continue
		}
		if _, _, err := Describe(t.Kind, t.Target); err == nil {
			out = append(out, t)
		}
	}
	return out
}

// StillTaken is list without what a person asked for again since, from this
// computer (Fix this on the finding of that host): the log of dir has it, the
// one there does not.
func StillTaken(dir, host string, list []Taken) []Taken {
	if len(list) == 0 {
		return nil
	}
	b, err := readLog(dir, false)
	if err != nil {
		return list
	}
	asked := lastWords(b, func(e logEntry) bool { return e.Action == "fix" && e.Mode != ModeAlone && e.Where == host })
	var out []Taken
	for _, t := range list {
		id, target := t.Kind, t.Target
		if id == "control" {
			id, target = t.Target, ""
		}
		if w, ok := asked[logKey(host, id, target)]; !ok || !w.At.After(t.At) {
			out = append(out, t)
		}
	}
	return out
}

// WasTaken says when list has that fix taken back.
func WasTaken(list []Taken, kind, target string) (at time.Time, ok bool) {
	for _, t := range list {
		if t.Kind == kind && t.Target == target && t.At.After(at) {
			at, ok = t.At, true
		}
	}
	return at, ok
}
