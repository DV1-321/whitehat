//go:build windows

package alarmtest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	av "whitehat/internal/antivirus"
	"whitehat/internal/winps"
)

// Local is this computer.
func Local() System { return local{} }

type local struct{}

// The account's name travels in the environment, and each command checks it
// again. The password is made inside the command, used once and forgotten:
// the account is switched off and removed within minutes.
const (
	envAccount = "WHITEHAT_ACCOUNT"
	psAdd      = `$n = $env:WHITEHAT_ACCOUNT
if ($n -cnotmatch '^wh-test-[0-9a-f]{6}$') { throw 'refused: not a name of the alarm test' }
$b = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$p = ConvertTo-SecureString ([Convert]::ToBase64String($b) + 'aA1!') -AsPlainText -Force
New-LocalUser -Name $n -Password $p -Disabled -AccountNeverExpires -UserMayNotChangePassword -Description '` + description + `' -ErrorAction Stop | Out-Null
'done'`
	psRemove = `$n = $env:WHITEHAT_ACCOUNT
if ($n -cnotmatch '^wh-test-[0-9a-f]{6}$') { throw 'refused: not a name of the alarm test' }
$u = Get-LocalUser -Name $n -ErrorAction SilentlyContinue
if ($u) {
  if ($u.Description -ne '` + description + `') { throw 'refused: that account was not made by the alarm test' }
  Remove-LocalUser -Name $n -ErrorAction Stop
}
'done'`
	description = "whitehat alarm test, removed within minutes"
	psTimeout   = 2 * time.Minute

	// psAntivirus lists the antivirus products Windows Security knows, with
	// the state each reports (antivirusOn reads it). Windows Server has no
	// Security Center: there it fails, and the test is made.
	psAntivirus = `Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { '{0}|{1}' -f $_.displayName, $_.productState }
'done'`
	psReadTimeout = 30 * time.Second
)

func (local) AddAccount(ctx context.Context, name string) error {
	if !ValidAccount(name) {
		return errors.New("refused: not a name of the alarm test")
	}
	return ps(ctx, psAdd, envAccount+"="+name)
}

func (local) RemoveAccount(ctx context.Context, name string) error {
	if !ValidAccount(name) {
		return errors.New("refused: not a name of the alarm test")
	}
	return ps(ctx, psRemove, envAccount+"="+name)
}

// Antivirus says whether the test file tests the antivirus that is on: not
// when each product Windows Security reports on is one whose makers chose not
// to report the test file. When Windows Security cannot be asked, the test
// is made.
func (local) Antivirus() (bool, string) {
	out, err := run(context.Background(), psReadTimeout, psAntivirus)
	if err != nil {
		return true, ""
	}
	ok, why := av.TestFileTests(antivirusOn(out))
	if !ok {
		why += ". Windows Security reports that its protection is on"
	}
	return ok, why
}

// refusedAsVirus says whether Windows refused a write because the antivirus
// found the file (ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED).
func refusedAsVirus(err error) bool {
	return errors.Is(err, syscall.Errno(225)) || errors.Is(err, syscall.Errno(226))
}

// ps runs one of the package's fixed commands with Windows' own PowerShell,
// as internal/contain does.
func ps(ctx context.Context, command string, env ...string) error {
	_, err := run(ctx, psTimeout, command, env...)
	return err
}

// run runs one of the package's fixed commands and returns what it wrote
// before its last line, which must be "done".
func run(ctx context.Context, timeout time.Duration, command string, env ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+command)
	cmd.Env = append(winps.Env(os.Environ()), env...)
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, lastLine(text))
	}
	if !strings.HasSuffix(text, "done") {
		return "", fmt.Errorf("the command did not finish: %s", lastLine(text))
	}
	return strings.TrimSuffix(text, "done"), nil
}

func lastLine(s string) string {
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSpace(s)
}
