package scan

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"whitehat/internal/collect"
	"whitehat/internal/winps"
)

// The SSH question (whitehat scan -ssh) asks each SSH server that answered
// the scan which ways of signing in it offers. It runs the OpenSSH client that
// is installed on this machine, once per address, and it follows the rules of
// the scan above:
//
//   - The arguments are compiled in (SSHArgs). The only thing added is one
//     address, and only an address that Plan chose, that parses as a private
//     or tailnet IPv4 address, and on which the scan just saw port 22 answer.
//     Nothing typed by a person and nothing read from a host reaches the
//     command line.
//   - It sends no password and no key. It asks to sign in as an account that
//     does not exist, with the method "none"; the server refuses, and its
//     refusal lists the methods it would take, for example
//     "Permission denied (publickey,password)".
//   - Only that one line is read, and only the method names in it that
//     OpenSSH is known to use are kept. The server's banner and every other
//     word it sends are never kept, printed or put in an error.
//   - A person starts it. Nothing schedules it.
//
// What it leaves behind: the server logs one refused sign-in for the account
// whitehat-probe, per address and run.
//
// What the answer does not prove: it is the answer for an unknown account,
// asked from this machine. A Match block in sshd_config can give other
// accounts or other addresses a different answer, and whether root may sign in
// is not shown at all.

// ProbeUser is the account name the question is asked for. It is made up: no
// such account is expected on any host, and no secret is sent for it.
const ProbeUser = "whitehat-probe"

// knownHostsName is the throwaway known-hosts file. It is named without a
// folder, so the argument never changes; ssh is started inside a private
// temporary folder (see askOne), which is where the file lands and is deleted.
const knownHostsName = "whitehat-probe-known-hosts"

// SSHArgs are the only arguments ssh is ever run with; the address is added at
// the end. -F none keeps the person's own ssh configuration out (no proxy
// command, no identity file, no host alias). -N asks for no command, should a
// server ever let the made-up account in. BatchMode never prompts.
// PreferredAuthentications=none with PubkeyAuthentication=no means no key and
// no password is offered. accept-new with a throwaway known-hosts file means
// the person's own known_hosts is neither read nor changed; that is safe here
// because nothing secret is sent, even to a server that is not the right one.
func SSHArgs() []string {
	return []string{"-F", "none", "-N",
		"-o", "BatchMode=yes",
		"-o", "PreferredAuthentications=none",
		"-o", "PubkeyAuthentication=no",
		"-o", "UserKnownHostsFile=" + knownHostsName,
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=5",
		"-p", "22",
		"-l", ProbeUser}
}

// SSHCoverage says, for the report, what the SSH question does and does not see.
const SSHCoverage = "port 22 only, asked once for an account that does not exist; no password and no key is sent; a different answer for other accounts or addresses (a Match block) and whether root may sign in are not seen"

// The states of one answer.
const (
	SSHOffered   = "offered"   // the server refused and listed its methods
	SSHUnreached = "unreached" // the ssh client could not connect
	SSHUnclear   = "unclear"   // anything else; what was said is not kept
)

// The reasons the question was not asked at all.
const (
	SSHNoClient     = "no-ssh-client"     // OpenSSH is not installed in its standard folder
	SSHUnsafeClient = "unsafe-ssh-client" // a non-administrator could replace the ssh program
	SSHNoTempFolder = "no-temp-folder"    // no private folder for the throwaway known-hosts file
)

// SSHProbe records that the SSH question was part of a scan, and with what.
type SSHProbe struct {
	Path   string   `json:"path,omitempty"`
	SHA256 string   `json:"sha256,omitempty"`
	Args   []string `json:"args"`
	NotRun string   `json:"not_run,omitempty"` // one of the reasons above; empty when it ran
}

// SSHAnswer is what one address answered.
type SSHAnswer struct {
	State   string   `json:"state"`
	Methods []string `json:"methods,omitempty"` // sorted; only names from sshMethods
	Millis  int64    `json:"millis"`
}

// sshMethods are the sign-in methods an OpenSSH server can list.
var sshMethods = map[string]bool{
	"publickey": true, "password": true, "keyboard-interactive": true,
	"hostbased": true, "gssapi-with-mic": true, "gssapi-keyex": true,
}

// KnownSSHMethod reports whether m is a sign-in method OpenSSH can list.
func KnownSSHMethod(m string) bool { return sshMethods[m] }

// maxProbeOutput is how much of what ssh printed is looked at: the end of it.
// A server's banner can be any length; the refusal is the last line.
const maxProbeOutput = 4 << 10

// probeTimeout bounds one question, connection and answer together.
const probeTimeout = 20 * time.Second

// probeAddress returns the address in the one form that is ever given to ssh,
// or false. It takes only what Plan can produce: an IPv4 address, private or
// tailnet, written as an address and nothing else (no name, no zone, no
// space, no option).
func probeAddress(s string) (string, bool) {
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return "", false
	}
	ip = ip.To4()
	if ip.IsLoopback() || ip.IsUnspecified() || linkLocal4.Contains(ip) || !(ip.IsPrivate() || tailnet4.Contains(ip)) {
		return "", false
	}
	return ip.String(), true
}

// sshCommand builds the one command the question runs. dir is the private
// folder ssh is started in.
func sshCommand(ctx context.Context, bin, dir string, env []string, address string) (*exec.Cmd, error) {
	addr, ok := probeAddress(address)
	if !ok {
		return nil, fmt.Errorf("not a private or tailnet IPv4 address; never given to ssh")
	}
	cmd := exec.CommandContext(ctx, bin, append(SSHArgs(), addr)...)
	cmd.Env = env
	cmd.Dir = dir
	cmd.Stdin = nil // the null device: nothing can be typed, nothing is sent
	cmd.Stdout = io.Discard
	cmd.WaitDelay = 2 * time.Second
	return cmd, nil
}

// tail keeps the last max bytes written to it.
type tail struct {
	buf []byte
	max int
}

func (t *tail) Write(p []byte) (int, error) {
	if len(p) >= t.max {
		t.buf = append(t.buf[:0], p[len(p)-t.max:]...)
		return len(p), nil
	}
	if over := len(t.buf) + len(p) - t.max; over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
	}
	t.buf = append(t.buf, p...)
	return len(p), nil
}

// ParseRefusal reads what the ssh client printed for one address. Everything
// in it except ssh's own fixed words is untrusted: a server can put any text
// in its banner. So only the last line counts, it must be exactly the refusal
// for the account and address that were asked, and every method in it must be
// a name OpenSSH uses. Anything else is "unclear", and no text is returned.
func ParseRefusal(out []byte, address string) (state string, methods []string) {
	if len(out) > maxProbeOutput {
		out = out[len(out)-maxProbeOutput:]
	}
	line := strings.TrimRight(string(out), "\r\n \t")
	if i := strings.LastIndexAny(line, "\r\n"); i >= 0 {
		line = line[i+1:]
	}
	if strings.HasPrefix(line, "ssh: connect to host "+address+" port 22: ") {
		return SSHUnreached, nil
	}
	list, ok := strings.CutPrefix(line, ProbeUser+"@"+address+": Permission denied (")
	if !ok {
		return SSHUnclear, nil
	}
	if list, ok = strings.CutSuffix(list, ")."); !ok {
		return SSHUnclear, nil
	}
	seen := map[string]bool{}
	for _, m := range strings.Split(list, ",") {
		if !sshMethods[m] || seen[m] {
			return SSHUnclear, nil
		}
		seen[m] = true
		methods = append(methods, m)
	}
	sort.Strings(methods)
	return SSHOffered, methods
}

// AskSSH asks every target of a finished scan on which port 22 answered, and
// writes the answers into the scan. It never fails the scan: when the question
// cannot be asked, the scan says so (SSHProbe.NotRun) and stays as it was.
func AskSSH(ctx context.Context, sc *Scan, stderr io.Writer) {
	if stderr == nil {
		stderr = io.Discard
	}
	info := &SSHProbe{Args: SSHArgs()}
	sc.SSHProbe = info
	notRun := func(reason, words string) {
		info.NotRun = reason
		fmt.Fprintf(stderr, "  SSH question not asked: %s\n", words)
	}
	if _, err := resolveSSH(); err != nil {
		notRun(SSHNoClient, "the OpenSSH client (ssh) is not installed in its standard folder on this computer")
		return
	}
	bin, err := SSHClient()
	if err != nil {
		notRun(SSHUnsafeClient, err.Error())
		return
	}
	sum, err := collect.FileSHA256(bin)
	if err != nil {
		notRun(SSHNoClient, "the ssh program could not be read")
		return
	}
	dir, err := os.MkdirTemp("", "whitehat-probe-*")
	if err != nil {
		notRun(SSHNoTempFolder, "no private temporary folder could be made")
		return
	}
	defer os.RemoveAll(dir)
	info.Path, info.SHA256 = bin, sum
	env := minimalEnv()
	if runtime.GOOS == "windows" {
		// The Windows client exits without a word when ProgramData is not set.
		pd := winps.ProgramData() // as Windows says it (see winps)
		if pd == "" {
			pd = `C:\ProgramData`
		}
		env = append(env, "ProgramData="+pd)
	}
	for i := range sc.Targets {
		t := &sc.Targets[i]
		if t.Error != "" || !hasPort(t.Open, 22) || ctx.Err() != nil {
			continue
		}
		a := askOne(ctx, bin, dir, env, t.Address)
		os.Remove(filepath.Join(dir, knownHostsName)) // each address starts with an empty file
		t.SSH = &a
		words := "the answer was not understood"
		switch a.State {
		case SSHOffered:
			words = "offers " + strings.Join(a.Methods, ", ")
		case SSHUnreached:
			words = "ssh could not connect"
		}
		fmt.Fprintf(stderr, "  %-10s %-16s SSH: %s\n", t.Host, t.Address, words)
	}
}

func hasPort(ports []int, p int) bool {
	for _, x := range ports {
		if x == p {
			return true
		}
	}
	return false
}

func askOne(ctx context.Context, bin, dir string, env []string, address string) SSHAnswer {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	cmd, err := sshCommand(ctx, bin, dir, env, address)
	if err != nil {
		return SSHAnswer{State: SSHUnclear} // cannot happen with Plan; never pass anything else to ssh
	}
	out := &tail{max: maxProbeOutput}
	cmd.Stderr = out
	start := time.Now()
	cmd.Run() // ssh exits with an error when it is refused, which is the expected answer
	a := SSHAnswer{Millis: time.Since(start).Milliseconds()}
	if ctx.Err() != nil {
		a.State = SSHUnclear // ran out of time; a cut-off line is not read
		return a
	}
	a.State, a.Methods = ParseRefusal(out.buf, cmd.Args[len(cmd.Args)-1])
	return a
}

// resolveSSH finds the OpenSSH client in its standard install folder. Like
// nmap, it is not looked up through PATH, which the calling shell controls.
func resolveSSH() (string, error) {
	var candidates []string
	if runtime.GOOS == "windows" {
		root := winps.Root() // as Windows names it, never as the environment does
		// Sysnative is how a 32-bit program sees the real System32 on 64-bit Windows.
		candidates = append(candidates, filepath.Join(root, "System32", "OpenSSH", "ssh.exe"), filepath.Join(root, "Sysnative", "OpenSSH", "ssh.exe"))
		if d := winps.ProgramFiles(); d != "" {
			candidates = append(candidates, filepath.Join(d, "OpenSSH", "ssh.exe"))
		}
	} else {
		candidates = []string{"/usr/bin/ssh", "/usr/local/bin/ssh", "/opt/homebrew/bin/ssh"}
	}
	if p := firstProgram(candidates); p != "" {
		return p, nil
	}
	return "", fmt.Errorf("ssh not found in its standard install folder")
}

// SSHClient is the OpenSSH client whitehat may run: the one in its standard
// install folder, refused when an ordinary account could replace it (see
// collect.BinaryProblem), Windows' own in System32\OpenSSH being accepted.
// It is never looked up through PATH, which the account's own environment
// can lengthen with folders of its own.
func SSHClient() (string, error) {
	bin, err := resolveSSH()
	if err != nil {
		return "", err
	}
	if problem := collect.BinaryProblem(bin); problem != "" && !windowsOwnSSH(bin) {
		return "", fmt.Errorf("%s: %s", bin, problem)
	}
	return bin, nil
}

// windowsOwnSSH reports whether bin is the OpenSSH client that comes with
// Windows, in System32\OpenSSH. That folder is outside Program Files, which
// BinaryProblem requires, but only Windows' own installer may write there: an
// ordinary user cannot replace the file. Nothing else in the Windows folder is
// accepted.
func windowsOwnSSH(bin string) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	root := winps.Root()
	for _, d := range []string{"System32", "Sysnative"} {
		if strings.EqualFold(filepath.Clean(bin), filepath.Join(root, d, "OpenSSH", "ssh.exe")) {
			return true
		}
	}
	return false
}

// firstProgram returns the first candidate that is a regular file, with links
// followed, or "".
func firstProgram(candidates []string) string {
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			continue
		}
		if st, err := os.Stat(real); err == nil && st.Mode().IsRegular() {
			return real
		}
	}
	return ""
}

// cleanSSH makes what a scan file says about the SSH question safe to use. A
// scan file is read back from disk and is untrusted: a state or a method name
// that this program does not write turns the answer into "unclear".
func (s *Scan) cleanSSH() {
	if p := s.SSHProbe; p != nil {
		switch p.NotRun {
		case "", SSHNoClient, SSHUnsafeClient, SSHNoTempFolder:
		default:
			p.NotRun = SSHNoClient
		}
	}
	for i := range s.Targets {
		a := s.Targets[i].SSH
		if a == nil {
			continue
		}
		ok := a.State == SSHOffered && len(a.Methods) > 0
		for _, m := range a.Methods {
			ok = ok && sshMethods[m]
		}
		switch {
		case ok:
			sort.Strings(a.Methods)
		case a.State == SSHUnreached:
			a.Methods = nil
		default:
			a.State, a.Methods = SSHUnclear, nil
		}
	}
}
