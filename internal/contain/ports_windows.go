//go:build windows

package contain

import (
	"context"
	"fmt"
	"strconv"
)

// Closing a port on Windows: one rule of Windows Defender Firewall per
// port, made and read by the fixed commands in ports.go. Windows Firewall
// does not filter loopback, so connections from this computer to itself
// stay possible without a rule of their own.

func closePort(ctx context.Context, port int) (bool, error) {
	if err := checkPort(port); err != nil {
		return false, err
	}
	out, err := ps(ctx, psPortClose, envPort+"="+strconv.Itoa(port))
	if err != nil {
		return false, fmt.Errorf("could not close TCP port %d: %w. %s", port, err, needAdmin)
	}
	return portClosed(out, port)
}

func openPort(ctx context.Context, port int) error {
	if err := checkPort(port); err != nil {
		return err
	}
	out, err := ps(ctx, psPortOpen, envPort+"="+strconv.Itoa(port))
	if err != nil {
		return fmt.Errorf("could not open TCP port %d again: %w. %s To do it by hand: open Windows Defender Firewall with Advanced Security (wf.msc) and delete the rule %q.", port, err, needAdmin, PortRuleName(port))
	}
	return portOpened(out, port)
}

func closedPorts(ctx context.Context) ([]int, error) {
	out, err := ps(ctx, psPortList)
	if err != nil {
		return nil, fmt.Errorf("could not read the firewall's rules: %w", err)
	}
	return parsePortList(out)
}
