package remediate

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"whitehat/internal/collect"
	"whitehat/internal/scan"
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
// are administrator rights. The path has no space and uses forward slashes,
// so cmd.exe, PowerShell and a bash (when one of them is the server's shell)
// all read it alike: bash would drop backslashes. A Windows installed in
// another folder than C:\Windows is not reached.
const RemotePowerShell = `C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe`

// remoteBoot is the whole command line the far side is given, the same for
// every command. It reads the script, as base64 text, from its standard
// input and runs it. A command line goes through cmd.exe there, which refuses
// lines longer than 8191 characters, and some of the catalogue's scripts are
// longer than that once encoded; standard input has no such limit. The base64
// text is read whole before anything of it runs.
//
// -OutputFormat Text: with -EncodedCommand and standard input that is not a
// console, PowerShell otherwise writes its errors as CLIXML, which a person
// cannot read.
var remoteBoot = RemotePowerShell + " -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand " + utf16Base64(winps.Prefix+
	"$s = [Console]::In.ReadToEnd(); . ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s))))")

// sshClient finds the ssh program (see scan.SSHClient); a variable only so
// that the tests can put a stand-in in its place.
var sshClient = scan.SSHClient

// sshElevated reports whether whitehat runs with administrator rights; a
// variable only for the tests.
var sshElevated = collect.Elevated

// SSH returns a Runner that runs each fixed command on another Windows host,
// through the OpenSSH client of the computer, as the person who started
// whitehat: their keys, their agent, their known_hosts. whitehat stores no
// credential and never asks for a password (BatchMode), so it can reach
// exactly the hosts that person can already reach without typing one.
//
// The far side gets a fixed command line (remoteBoot), and the script goes
// to it as base64 text on standard input, so no shell on either side
// interprets it. The target name is set inside that script from its own
// base64 text, so it cannot end a string or add a command.
func SSH(dest string) Runner { return SSHFor(dest, 0) }

// SSHFor is SSH with its own time limit for one command, for work that is
// known to take longer than a fix: a read-only collection (see
// internal/recheck). 0 keeps the limit of a fix.
func SSHFor(dest string, most time.Duration) Runner {
	return func(parent context.Context, command, target string) (string, error) {
		ctx := parent
		if !ValidDest(dest) {
			return "", fmt.Errorf("%q is not an SSH destination of the form user@host", dest)
		}
		d := most
		if d <= 0 {
			d = limit(ctx)
		}
		bin, err := sshClient()
		if err != nil {
			return "", fmt.Errorf("no ssh program whitehat may run: %v", err)
		}
		ctx, cancel := context.WithTimeout(parent, d)
		defer cancel()
		elevated := sshElevated()
		cmd := exec.CommandContext(ctx, bin, sshArgs(dest)...)
		// Windows' own folders put back, and nothing that has a .NET program
		// load code of the account's choosing (see winps.Env); with
		// administrator rights, nothing that names a program for ssh to run.
		cmd.Env = sshEnv(winps.Env(os.Environ()), elevated)
		cmd.Stdin = strings.NewReader(base64.StdEncoding.EncodeToString([]byte(remoteScript(command, target))))
		// Do not hang past the time limit when a child keeps the output open.
		cmd.WaitDelay = 10 * time.Second
		// The other host decides how much it sends; no more than this is kept.
		var buf capped
		cmd.Stdout, cmd.Stderr = &buf, &buf
		err = cmd.Run()
		out := buf.b
		if err == nil && buf.over {
			return "", &TooMuchError{Dest: dest}
		}
		if err != nil {
			// Stopped at the limit, ssh says nothing itself.
			if ranOut(ctx, parent) {
				return "", &TooLongError{Away: true, Most: d}
			}
			hint := ""
			var ee *exec.ExitError
			if elevated && errors.As(err, &ee) && ee.ExitCode() == 255 {
				hint = " (with administrator rights whitehat does not read your SSH configuration file, ~/.ssh/config, so a host name, port, key or jump host set only there is not used: write the address the host is reached at in the charter's ssh column, or start this from a prompt without administrator rights)"
			}
			return "", fmt.Errorf("%v: %s%s", err, PlainText(string(out)), hint)
		}
		return string(out), nil
	}
}

// TooMuchError is another host sending more than remoteMost for one command:
// it was reached, and answered too much.
type TooMuchError struct{ Dest string }

func (e *TooMuchError) Error() string {
	return fmt.Sprintf("%s answered over SSH with more than %d MB, which no answer of whitehat's is; nothing of it was used", e.Dest, remoteMost>>20)
}

// remoteMost is the most that is kept of what another host sends for one
// command. An inventory, the largest answer, is a few megabytes as base64.
const remoteMost = 64 << 20

// capped keeps the first remoteMost bytes written to it and drops the rest,
// so that a host cannot fill this computer's memory.
type capped struct {
	b    []byte
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := remoteMost - len(c.b); room >= len(p) {
		c.b = append(c.b, p...)
	} else {
		c.b, c.over = append(c.b, p[:room]...), true
	}
	return len(p), nil
}

// PlainText is the text of another host's error as a person may be shown it:
// without the escape codes and other control characters a terminal would act
// on (a host someone else controls could use them to hide or fake lines), and
// no longer than a screen.
func PlainText(s string) string {
	var b strings.Builder
	// An escape sequence is dropped whole: ESC and one character; a control
	// sequence (ESC [) up to its final character; an operating system command
	// (ESC ], such as a window title) up to its end, BEL or ESC \. A line
	// break ends any of them.
	const (
		plain = iota
		esc
		csi
		osc
	)
	state := plain
	for _, r := range s {
		if state != plain && r == '\n' {
			state = plain
		}
		switch {
		case state == esc:
			switch r {
			case '[':
				state = csi
			case ']':
				state = osc
			default:
				state = plain
			}
			continue
		case state == csi:
			if r >= 0x40 && r <= 0x7e {
				state = plain
			}
			continue
		case state == osc:
			if r == 0x07 {
				state = plain
			} else if r == 0x1b {
				state = esc // ESC \ ends it; the backslash goes as ESC's one character
			}
			continue
		}
		switch {
		case r == 0x1b:
			state = esc
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			// other control characters and the marks that turn text around
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if r := []rune(out); len(r) > 4000 {
		out = string(r[:4000]) + " ..."
	}
	return out
}

// sshHelpers are the variables that make the ssh program run a program or
// load a library of their naming: a security key's helper and provider, and
// the program that asks for a passphrase or a confirmation, which DISPLAY
// also wakes. Any program running as the account can set them, for every
// later start (HKCU\Environment).
var sshHelpers = []string{"SSH_SK_HELPER", "SSH_SK_PROVIDER", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "DISPLAY"}

// sshEnv is env without sshHelpers when ssh runs with administrator rights.
func sshEnv(env []string, elevated bool) []string {
	if !elevated {
		return env
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		keep := true
		for _, h := range sshHelpers {
			keep = keep && !strings.EqualFold(name, h)
		}
		if keep {
			out = append(out, kv)
		}
	}
	return out
}

// sshArgs are the ssh program's arguments for one command.
func sshArgs(dest string) []string {
	args := []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=15"}
	if sshElevated() {
		// With administrator rights, no configuration file: the account's
		// ~/.ssh/config can name commands for ssh to run (ProxyCommand, Match
		// exec) or a library to load, and any program running as that account
		// can write it. Keys in their standard files and the agent still
		// serve; a host name the file alone knows does not.
		args = append(args, "-F", "none")
	}
	return append(args, "--", dest, remoteBoot)
}

// remoteScript is the script the far side runs. Its PowerShell runs with
// that person's rights, which for an administrator over SSH are
// administrator rights: it too may load modules from Windows' own folder
// only (see winps). It ends as -Command would: a last statement that failed
// (a program that exited with an error, a written error) fails the whole.
func remoteScript(command, target string) string {
	return winps.Prefix + "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; " +
		"$env:WHITEHAT_TARGET = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" +
		base64.StdEncoding.EncodeToString([]byte(target)) + "')); " + command + "\nif (-not $?) { exit 1 }"
}

// utf16Base64 is script as PowerShell's -EncodedCommand takes it.
func utf16Base64(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 0, len(u)*2)
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return base64.StdEncoding.EncodeToString(b)
}
