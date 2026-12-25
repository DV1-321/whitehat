//go:build !windows

package isolate

import (
	"context"
	"errors"
)

type local struct{}

var errManual = errors.New("emergency isolation is built for Windows only so far. On Linux, as root: nmcli networking off (or: ip link set <interface> down). On macOS: networksetup -setnetworkserviceenabled <service> off")

func (local) Up(context.Context) ([]Adapter, error)      { return nil, errManual }
func (local) Off(context.Context) ([]Adapter, error)     { return nil, errManual }
func (local) Present(context.Context) ([]Adapter, error) { return nil, errManual }
func (local) Disable(context.Context, []Adapter) error   { return errManual }
func (local) Enable(context.Context, []Adapter) error    { return errManual }

// Manual is what a person has to do where whitehat cannot cut this computer
// off the network itself; nil where it can.
func Manual() error { return errManual }
