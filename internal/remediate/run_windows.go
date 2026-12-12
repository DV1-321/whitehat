//go:build windows

package remediate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"whitehat/internal/winps"
)

// Supported says whether the catalogue applies to this operating system.
const Supported = true

// A variable only so that the tests can model one system on any other.
var thisOS = "windows"

// Local runs a command with Windows' own PowerShell. A failing command is an
// error, so a fix that did not work is never reported as done.
func Local(ctx context.Context, command, target string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, limit(ctx))
	defer cancel()
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+"$ErrorActionPreference = 'Stop'; "+command)
	// PSModulePath is dropped: when whitehat is started from PowerShell 7 it
	// points at that version's modules, and Windows PowerShell then fails to
	// load its own (Get-Acl, for one). The command then sets it to Windows
	// PowerShell's own folder alone (see winps).
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(kv), "PSMODULEPATH=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "WHITEHAT_TARGET="+target)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
