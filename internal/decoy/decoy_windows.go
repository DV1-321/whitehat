//go:build windows

package decoy

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/winps"
)

// Supported says whether decoy accounts and read auditing exist for this
// operating system.
const Supported = true

type local struct{}

// ps runs one of the fixed commands with Windows' own PowerShell. target is
// handed over in the environment, never in the command.
func ps(ctx context.Context, command, target string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+"$ErrorActionPreference = 'Stop'; "+command)
	// PSModulePath is dropped: when whitehat is started from PowerShell 7 it
	// points at that version's modules, and Windows PowerShell then fails to
	// load its own. The command sets it to Windows' own folder (see winps).
	for _, kv := range os.Environ() {
		up := strings.ToUpper(kv)
		if !strings.HasPrefix(up, "PSMODULEPATH=") && !strings.HasPrefix(up, "WHITEHAT_TARGET=") {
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

func auditpol(ctx context.Context, args []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "auditpol.exe")
	out, err := exec.CommandContext(ctx, exe, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (local) AccountState(ctx context.Context, name string) (bool, bool, int, error) {
	out, err := ps(ctx, psAccountState, name)
	if err != nil {
		return false, false, 0, err
	}
	return parseAccountState(out)
}

func (local) CreateAccount(ctx context.Context, name string) error {
	_, err := ps(ctx, psCreateAccount, name)
	return err
}

func (local) DeleteAccount(ctx context.Context, name string) error {
	_, err := ps(ctx, psDeleteAccount, name)
	return err
}

func (local) FileAuditing(ctx context.Context) (bool, error) {
	out, err := auditpol(ctx, auditpolGet)
	if err != nil {
		return false, err
	}
	return parseAuditpol(out)
}

func (local) SetFileAuditing(ctx context.Context, on bool) error {
	_, err := auditpol(ctx, auditpolSet(on))
	return err
}

func (local) AuditFile(ctx context.Context, path string) error {
	_, err := ps(ctx, psAuditFile, path)
	return err
}

func (local) UnauditFile(ctx context.Context, path string) error {
	_, err := ps(ctx, psUnauditFile, path)
	return err
}
