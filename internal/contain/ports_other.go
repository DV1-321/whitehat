//go:build !windows && !linux

package contain

import "context"

// Closing a port is built for Windows and Linux only. On macOS the
// application firewall works per program, not per port, and pf is left to
// the containment rules; the person turns the service off instead.

func closePort(context.Context, int) (bool, error) { return false, ErrPortsManual }
func openPort(context.Context, int) error          { return ErrPortsManual }
func closedPorts(context.Context) ([]int, error)   { return nil, nil }
