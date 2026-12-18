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
	"strings"
	"time"

	"whitehat/internal/winps"
)

type local struct{}

const (
	needAdmin = "Creating and removing firewall rules needs administrator rights."
	manual    = "To do it by hand: open Windows Defender Firewall with Advanced Security (wf.msc) and delete the rules in the group \"" + Group + "\"."
)

// psTimeout bounds one command. The firewall cmdlets are slow to load: on
// the computer this was written on, each run took 24 to 33 seconds.
const psTimeout = 90 * time.Second

// ps runs one of the package's fixed commands with Windows' own PowerShell.
// The values travel in the environment; nothing is added to the command.
func ps(ctx context.Context, command string, env ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, psTimeout)
	defer cancel()
	// Windows' own PowerShell from the folder Windows names; PSModulePath is
	// dropped and Windows' folders put back, as in remediate (see winps).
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
