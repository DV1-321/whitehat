//go:build !windows

package isolate

import (
	"context"
	"errors"
)

type local struct{}

var errManual = errors.New("emergency isolation is built for Windows only so far. On Linux, as root: nmcli networking off (or: ip link set <interface> down). On macOS: networksetup -setnetworkserviceenabled <service> off")

func (local) Up(context.Context) ([]Adapter, error) { return nil, errManual }
func (local) Disable(context.Context, []int) error  { return errManual }
func (local) Enable(context.Context, []int) error   { return errManual }

// Elevate is not available here; run the command with sudo.
func Elevate(string, []string) error { return errManual }

// ElevateWait is not available here either.
func ElevateWait(string, []string) (func(), error) { return nil, errManual }
