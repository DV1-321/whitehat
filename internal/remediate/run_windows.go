//go:build windows

package remediate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"whitehat/internal/winps"
)

// Supported says whether the catalogue applies to this operating system.
const Supported = true

// A variable only so that the tests can model one system on any other.
var thisOS = "windows"

// Local runs a command with Windows' own PowerShell. A failing command is an
// error, so a fix that did not work is never reported as done.
func Local(parent context.Context, command, target string) (string, error) {
	most := limit(parent)
	ctx, cancel := context.WithTimeout(parent, most)
	defer cancel()
	// Windows' own PowerShell, from the folder Windows names, never from one
	// the environment names (see winps).
	cmd := exec.CommandContext(ctx, winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+"$ErrorActionPreference = 'Stop'; "+command)
	// PSModulePath is dropped: when whitehat is started from PowerShell 7 it
	// points at that version's modules, and Windows PowerShell then fails to
	// load its own (Get-Acl, for one). The command then sets it to Windows
	// PowerShell's own folder alone. SystemRoot and the Program Files
	// folders are put back as Windows says them, for the commands that use
	// them.
	cmd.Env = append(winps.Env(os.Environ()), "WHITEHAT_TARGET="+target)
	// Do not hang past the time limit when a child keeps the output open.
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Stopped at the limit, the program says nothing itself.
		if ranOut(ctx, parent) {
			return "", &TooLongError{Most: most}
		}
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
