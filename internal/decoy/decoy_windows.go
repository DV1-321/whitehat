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
	// Windows' own PowerShell from the folder Windows names; PSModulePath is
	// dropped and Windows' folders put back, as in remediate (see winps).
	cmd := exec.CommandContext(ctx, winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+"$ErrorActionPreference = 'Stop'; "+command)
	for _, kv := range winps.Env(os.Environ()) {
		if !strings.HasPrefix(strings.ToUpper(kv), "WHITEHAT_TARGET=") {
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
	cmd := exec.CommandContext(ctx, filepath.Join(winps.System32(), "auditpol.exe"), args...)
	cmd.Env = winps.Env(os.Environ())
	out, err := cmd.CombinedOutput()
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
	out, err := auditpol(ctx, []string{"/get", "/subcategory:" + fileSystemAudit, "/r"})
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
