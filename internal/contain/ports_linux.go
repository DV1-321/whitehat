//go:build linux

package contain

// Closing a port on Linux: nftables only (see ports.go). iptables is not
// used for this: on a computer without nft, whitehat says how to close the
// port by hand.

import (
	"context"
	"fmt"
)

// errNoNft is said when nft is not installed.
func errNoNft(port int) error {
	return fmt.Errorf("nftables is not installed (nft was not found in /usr/sbin or /sbin), so whitehat cannot close TCP port %d here; nothing was changed. Close it by hand, for example with \"sudo ufw deny %d/tcp\", or turn off the service that uses it", port, port)
}

// linuxPorts is whitehat's nftables ports table on this computer. none is
// true when nft is not installed.
func linuxPorts() (n nftPorts, none bool, err error) {
	if !isRoot() {
		return nftPorts{}, false, errNotRoot
	}
	bin, err := firstBinary(nftPaths)
	if err != nil {
		return nftPorts{}, false, err
	}
	if bin == "" {
		return nftPorts{}, true, nil
	}
	return nftPorts{bin: bin, run: execRun}, false, nil
}

func closePort(ctx context.Context, port int) (bool, error) {
	if err := checkPort(port); err != nil {
		return false, err
	}
	n, none, err := linuxPorts()
	switch {
	case err != nil:
		return false, fmt.Errorf("%w; nothing was changed", err)
	case none:
		return false, errNoNft(port)
	}
	return n.close(ctx, port)
}

// openPort: without nft, whitehat cannot have made a rule, so there is
// nothing to remove.
func openPort(ctx context.Context, port int) error {
	if err := checkPort(port); err != nil {
		return err
	}
	n, none, err := linuxPorts()
	switch {
	case err != nil:
		return fmt.Errorf("%w; nothing was changed", err)
	case none:
		return nil
	}
	return n.open(ctx, port)
}

// closedPorts: without nft, whitehat cannot have closed a port.
func closedPorts(ctx context.Context) ([]int, error) {
	n, none, err := linuxPorts()
	if err != nil || none {
		return nil, err
	}
	return n.list(ctx)
}
