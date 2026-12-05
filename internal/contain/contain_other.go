//go:build !windows

package contain

import (
	"context"
	"errors"
	"net/netip"
)

type local struct{}

var errManual = errors.New("blocking an address is built for Windows only so far; nothing was changed here. On Linux, as root: nft or iptables (for example: iptables -I INPUT -s <address> -j DROP, and -I OUTPUT -d <address> -j DROP). On macOS: a pf rule")

func (local) Look(context.Context) (Facts, error)                   { return Facts{}, errManual }
func (local) Add(context.Context, netip.Addr, string, string) error { return errManual }
func (local) Remove(context.Context, []string) error                { return errManual }
