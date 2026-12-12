package remediate

import (
	"context"
	"encoding/base64"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"whitehat/internal/winps"
)

// destRe is what an SSH destination in the charter may look like: user@host,
// plain characters only. It cannot start with "-", so it can never be read as
// an option of the ssh program.
var destRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}@[A-Za-z0-9][A-Za-z0-9._-]{0,253}$`)

// ValidDest reports whether s can be used as an SSH destination.
func ValidDest(s string) bool { return destRe.MatchString(s) }

// RemotePowerShell is how the far side starts Windows PowerShell: by its
// whole path. Windows' SSH server hands the command to cmd.exe, in the
// account's home folder, and cmd.exe looks in that folder before the path: a
// bare "powershell.exe" there, which any program running as the account can
// put, would run with the rights of the session, which for an administrator
// are administrator rights. The path has no space, so cmd.exe and PowerShell
// (when it is the server's shell) read it alike. A Windows installed in
// another folder than C:\Windows is not reached.
const RemotePowerShell = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

// SSH returns a Runner that runs each fixed command on another Windows host,
// through the ssh program of the person who started whitehat: their keys,
// their agent, their known_hosts. whitehat stores no credential and never
// asks for a password (BatchMode), so it can reach exactly the hosts that
// person can already reach without typing one.
//
// The command travels as PowerShell's -EncodedCommand, so no shell on either
// side interprets it. The target name is set inside that script from its own
// base64 text, so it cannot end a string or add a command.
func SSH(dest string) Runner { return SSHFor(dest, 0) }

// SSHFor is SSH with its own time limit for one command, for work that is
// known to take longer than a fix: a read-only collection (see
// internal/recheck). 0 keeps the limit of a fix.
func SSHFor(dest string, most time.Duration) Runner {
	return func(ctx context.Context, command, target string) (string, error) {
		if !ValidDest(dest) {
			return "", fmt.Errorf("%q is not an SSH destination of the form user@host", dest)
		}
		d := most
		if d <= 0 {
			d = limit(ctx)
		}
		ctx, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		cmd := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "--", dest,
			RemotePowerShell+" -NoProfile -NonInteractive -EncodedCommand "+encodeScript(command, target))
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
		}
		return string(out), nil
	}
}

func encodeScript(command, target string) string {
	// The far side's PowerShell runs with that person's rights, which for an
	// administrator over SSH are administrator rights: it too may load modules
	// from Windows' own folder only (see winps).
	script := winps.Prefix + "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; " +
		"$env:WHITEHAT_TARGET = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" +
		base64.StdEncoding.EncodeToString([]byte(target)) + "')); " + command
	u := utf16.Encode([]rune(script))
	b := make([]byte, 0, len(u)*2)
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return base64.StdEncoding.EncodeToString(b)
}
