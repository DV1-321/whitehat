//go:build windows

package admins

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"whitehat/internal/winps"
)

// GroupRe is the group names whitehat acts on. On Windows it is only
// "administrators": the group with the SID S-1-5-32-544, whatever its local
// name.
var GroupRe = regexp.MustCompile(`^administrators$`)

func local() system { return winSys{ps: ps} }

// psTimeout bounds one command.
const psTimeout = 90 * time.Second

// ps runs one of the package's fixed commands with Windows' own PowerShell.
// The values travel in the environment; nothing is added to the command.
func ps(ctx context.Context, command string, env ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, psTimeout)
	defer cancel()
	// Windows' own PowerShell from the folder Windows names; PSModulePath is
	// limited to its own modules and Windows' folders put back (see winps).
	cmd := exec.CommandContext(ctx, winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+command)
	cmd.Env = append(winps.Env(os.Environ()), env...)
	// Do not hang past the time limit when a child keeps the output open.
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	if !strings.HasSuffix(strings.TrimSpace(string(out)), "done") {
		return "", fmt.Errorf("the command did not finish: %s", strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
