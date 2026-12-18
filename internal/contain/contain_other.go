//go:build !windows && !linux && !darwin

package contain

import (
	"context"
	"errors"
	"net/netip"
)

type local struct{}

const (
	needAdmin = "Changing the firewall needs administrator (root) rights."
	manual    = "To do it by hand: remove the block rules from this computer's firewall."
)

var errManual = errors.New("blocking an address is built for Windows, Linux and macOS only so far; nothing was changed here. Block it by hand at this computer's firewall, as root (for example with pf: a table and \"block drop quick from <table>\")")

func (local) Look(context.Context) (Facts, error)                   { return Facts{}, errManual }
func (local) Add(context.Context, netip.Addr, string, string) error { return errManual }
func (local) Remove(context.Context, []string) error                { return errManual }
