//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/winps"
)

// Removing whitehat while it is open. Windows does not delete the file of a
// program that is running, so the removal first closes whitehat's own
// programs: the page ("whitehat ui"), the shield by the clock, the live watch
// and whatever else runs from the install folder. A program is whitehat's own
// only by the folder its file is in, never by its name: a whitehat.exe
// somewhere else on the computer is not touched.

// proc is one running program.
type proc struct {
	PID  int
	Path string // its program file
	Cmd  string // its command line
}

// The computer behind the removal; tests put stand-ins here.
var (
	listProcs  = cimProcs
	stopProcs  = psStop
	removeFile = os.Remove
	pause      = time.Sleep
)

const (
	stopTries   = 10 // a second apart
	removeTries = 20 // a quarter of a second apart
)

// inFolder reports whether the file path lies inside the folder dir.
func inFolder(path, dir string) bool {
	if path == "" || dir == "" {
		return false
	}
	path, dir = filepath.Clean(path), filepath.Clean(dir)
	return len(path) > len(dir)+1 && strings.EqualFold(path[:len(dir)], dir) && path[len(dir)] == filepath.Separator
}

// ours picks whitehat's own programs out of all: those whose file is inside
// dest. This setup program is left out, by its number and by its file (it
// removes itself last).
func ours(all []proc, dest string, selfPID int, self string) []proc {
	var out []proc
	for _, p := range all {
		if p.PID == selfPID || !inFolder(p.Path, dest) {
			continue
		}
		if self != "" && strings.EqualFold(filepath.Clean(p.Path), filepath.Clean(self)) {
			continue
		}
		out = append(out, p)
	}
	return out
}

var (
	pageCmd  = regexp.MustCompile(`\sui(\s|$)`)
	iconCmd  = regexp.MustCompile(`\sicon(\s|$)`)
	watchCmd = regexp.MustCompile(`\swatch(\s|$)`)
	fixCmd   = regexp.MustCompile(`\sfix(\s|$)`)
)

// what names a program of whitehat's in plain words.
func what(p proc) string {
	if strings.HasPrefix(strings.ToLower(filepath.Base(p.Path)), "osqueryi.exe") {
		return "whitehat's reader of this computer (osqueryi.exe)"
	}
	switch {
	case pageCmd.MatchString(p.Cmd):
		return "the whitehat page"
	case iconCmd.MatchString(p.Cmd):
		return "the whitehat shield by the clock"
	case watchCmd.MatchString(p.Cmd):
		return "the live watch"
	case fixCmd.MatchString(p.Cmd):
		return "a Fix this window"
	}
	return "a whitehat program (" + filepath.Base(p.Path) + ")"
}

// stopOurs closes whitehat's own programs and waits for them to end. stopped
// are those that ended, left those still running after the wait. err is set
// only when the running programs could not be listed.
func stopOurs(dest string, selfPID int, self string) (stopped, left []proc, err error) {
	seen := map[int]bool{}
	var met []proc
	for try := 0; ; try++ {
		all, err := listProcs()
		if err != nil {
			return nil, nil, err
		}
		left = ours(all, dest, selfPID, self)
		var ids []int
		for _, p := range left {
			ids = append(ids, p.PID)
			if !seen[p.PID] {
				seen[p.PID] = true
				met = append(met, p)
			}
		}
		if len(left) == 0 || try >= stopTries {
			break
		}
		stopProcs(ids, dest) // one that does not end is still listed next time
		pause(time.Second)
	}
	still := map[int]bool{}
	for _, p := range left {
		still[p.PID] = true
	}
	for _, p := range met {
		if !still[p.PID] {
			stopped = append(stopped, p)
		}
	}
	return stopped, left, nil
}

// removeOne removes a file, trying again for a few seconds: Windows lets go
// of the file of a program a moment after the program ended.
func removeOne(path string) error {
	err := removeFile(path)
	for try := 0; err != nil && !os.IsNotExist(err) && try < removeTries; try++ {
		pause(250 * time.Millisecond)
		err = removeFile(path)
	}
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

const again = "run the removal again (Settings, Apps, Installed apps, Tenkai whitehat, Uninstall)"

// removeProgram closes whitehat's own programs running from dest and then
// removes files, in the order given; whitehat.exe comes last in it, so that
// when a file stays, the program is still whole. dropTasks removes the
// scheduled tasks; it is called only once nothing of whitehat runs any more,
// so a removal that cannot go on leaves whitehat as it was. What happened is
// written to w in plain words. An error means whitehat was not removed.
func removeProgram(w io.Writer, dest string, files []string, selfPID int, self string, dropTasks func()) error {
	stopped, left, err := stopOurs(dest, selfPID, self)
	if err != nil {
		// Not a reason to stop: a file that is still in use says so below.
		fmt.Fprintf(w, "  could not see which whitehat programs are open (%v); going on\n", err)
	}
	for _, p := range stopped {
		fmt.Fprintf(w, "  closed            %s\n", what(p))
	}
	if len(left) > 0 {
		said := map[string]bool{}
		for _, p := range left {
			if n := what(p); !said[n] {
				said[n] = true
				fmt.Fprintf(w, "  still open        %s: it did not close\n", n)
			}
		}
		fmt.Fprintln(w, "  Nothing was removed; whitehat is still installed.")
		fmt.Fprintln(w, "  Close the whitehat page and every whitehat window, then")
		fmt.Fprintln(w, "  "+again+".")
		fmt.Fprintln(w, "  If it still does not close, restart the computer and do the same.")
		fmt.Fprintln(w, "  Until then whitehat's live watch may be off; it starts again with the computer.")
		return errors.New("whitehat is still open, so it was not removed")
	}
	dropTasks()
	for _, p := range files {
		if err := removeOne(p); err != nil {
			fmt.Fprintf(w, "  NOT removed       %s\n", p)
			fmt.Fprintf(w, "                    Windows says: %v\n", err)
			fmt.Fprintln(w, "  Another program still has that file open, so whitehat was not removed.")
			fmt.Fprintln(w, "  Its scheduled tasks are gone, so it no longer runs by itself.")
			fmt.Fprintln(w, "  Close every whitehat window, then")
			fmt.Fprintln(w, "  "+again+".")
			fmt.Fprintln(w, "  If the file still stays, restart the computer and do the same.")
			return fmt.Errorf("could not remove %s, so whitehat was not removed", filepath.Base(p))
		}
	}
	return nil
}

// procsScript lists every running program whose file Windows names: number,
// file and command line. The setup program runs with administrator rights, so
// it sees those of every account.
const procsScript = `$ErrorActionPreference = 'Stop'
Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath } | ForEach-Object { '{0}|{1}|{2}' -f $_.ProcessId, $_.ExecutablePath, ("$($_.CommandLine)" -replace '\s+', ' ') }`

func cimProcs() ([]proc, error) {
	cmd := exec.Command(winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+procsScript)
	cmd.Env = winps.Env(os.Environ())
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("Windows PowerShell did not list them: %v", err)
	}
	return parseProcs(string(out)), nil
}

// parseProcs reads the lines of procsScript. No file name holds a "|".
func parseProcs(out string) []proc {
	var ps []proc
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		f := strings.SplitN(strings.TrimSpace(line), "|", 3)
		if len(f) < 2 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(f[0]))
		if err != nil || pid <= 0 || f[1] == "" {
			continue
		}
		p := proc{PID: pid, Path: f[1]}
		if len(f) == 3 {
			p.Cmd = f[2]
		}
		ps = append(ps, p)
	}
	return ps
}

// stopScript ends the programs with the given numbers, each only when its
// file is, at that moment, still inside the install folder: a number may have
// passed to another program since the list was made. The folder and the
// numbers travel in environment variables, never in the command text.
const stopScript = `$dir = $env:WHITEHAT_SETUP_DIR
foreach ($id in ($env:WHITEHAT_SETUP_PIDS -split ',')) {
  $n = 0
  if (-not [int]::TryParse($id, [ref]$n) -or $n -le 0 -or $n -eq $PID) { continue }
  $p = Get-CimInstance Win32_Process -Filter "ProcessId=$n" -ErrorAction SilentlyContinue
  if ($p -and $p.ExecutablePath -and $p.ExecutablePath.StartsWith($dir + '\', 'OrdinalIgnoreCase')) { Stop-Process -Id $n -Force -ErrorAction SilentlyContinue }
}`

func psStop(pids []int, dest string) error {
	if len(pids) == 0 {
		return nil
	}
	ids := make([]string, len(pids))
	for i, id := range pids {
		ids[i] = strconv.Itoa(id)
	}
	cmd := exec.Command(winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+stopScript)
	cmd.Env = append(winps.Env(os.Environ()), "WHITEHAT_SETUP_DIR="+filepath.Clean(dest), "WHITEHAT_SETUP_PIDS="+strings.Join(ids, ","))
	return cmd.Run()
}
