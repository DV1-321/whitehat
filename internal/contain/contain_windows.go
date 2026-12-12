//go:build windows

package contain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/winps"
)

type local struct{}

// psTimeout bounds one command. The firewall cmdlets are slow to load: on
// the computer this was written on, each run took 24 to 33 seconds.
const psTimeout = 90 * time.Second

// ps runs one of the package's fixed commands with Windows' own PowerShell.
// The values travel in the environment; nothing is added to the command.
func ps(ctx context.Context, command string, env ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, psTimeout)
	defer cancel()
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+command)
	// PSModulePath is dropped, as in remediate: started from PowerShell 7 it
	// points at that version's modules, and Windows PowerShell then fails to
	// load its own. The command sets it to Windows' own folder (see winps).
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(kv), "PSMODULEPATH=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	if !strings.HasSuffix(strings.TrimSpace(string(out)), "done") {
		return "", fmt.Errorf("the command did not finish: %s", strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (local) Look(ctx context.Context) (Facts, error) {
	// This computer's own addresses come from Go, not from a command.
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return Facts{}, err
	}
	var own []netip.Prefix
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP.To4()); ok {
				ones, _ := n.Mask.Size()
				own = append(own, netip.PrefixFrom(ip, ones))
			}
		}
	}
	out, err := ps(ctx, psLook)
	if err != nil {
		return Facts{}, err
	}
	f, err := parseLook(out)
	f.Own = own
	return f, err
}

func (local) Add(ctx context.Context, addr netip.Addr, in, out string) error {
	// Checked again here, next to the command: a plain IPv4 address, and
	// only the two names that belong to it.
	if !addr.Is4() || (in != "" && in != ruleName("in", addr)) || (out != "" && out != ruleName("out", addr)) {
		return errors.New("refused: not an IPv4 address with its own rule names")
	}
	_, err := ps(ctx, psAdd, envAddr+"="+addr.String(), envIn+"="+in, envOut+"="+out)
	return err
}

func (local) Remove(ctx context.Context, names []string) error {
	if len(names) == 0 {
		return nil
	}
	for _, n := range names {
		if _, _, ok := nameAddr(n); !ok {
			return fmt.Errorf("refused: %q is not a rule name of whitehat's", n)
		}
	}
	_, err := ps(ctx, psRemove, envNames+"="+strings.Join(names, ","))
	return err
}
