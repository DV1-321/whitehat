//go:build linux

package remediate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Supported says whether the catalogue applies to this operating system.
const Supported = true

// A variable only so that the tests can model one system on any other.
var thisOS = "linux"

// Local runs a command with the system's own shell, by its fixed path, and
// with a fixed search path: the folders only root can write to. A failing
// command is an error, so a fix that did not work is never reported as done.
func Local(parent context.Context, command, target string) (string, error) {
	most := limit(parent)
	ctx, cancel := context.WithTimeout(parent, most)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=" + os.Getenv("HOME"), "WHITEHAT_TARGET=" + target}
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
