//go:build linux

package contain

// Linux blocks with nftables when nft is installed (/usr/sbin/nft or
// /sbin/nft), else with iptables (/usr/sbin/iptables or /sbin/iptables): see
// unix_nft.go and unix_ipt.go. IPv4 only, as on Windows.
//
// Tested against recorded output of nft and iptables, and tried once on a
// real firewall (Ubuntu 26.04 under WSL 2: nft 1.1.6, iptables 1.8.11 with
// nf_tables) by the trial in real_linux_test.go, which blocks a
// documentation address and takes it off again:
//
//	sudo WHITEHAT_CONTAIN_REAL=1 go test -run TestRealFirewall -v ./internal/contain/

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
)

type local struct{}

const (
	needAdmin = "Changing the firewall needs root: run whitehat with sudo."
	manual    = "To do it by hand, as root: \"nft list table inet " + nftTable + "\" (or \"iptables -S " + iptChain + "\") shows whitehat's rules, and \"nft delete table inet " + nftTable + "\" (or \"iptables -F " + iptChain + "\") removes them all."
)

var errNoFirewall = errors.New("neither nft nor iptables was found in /usr/sbin or /sbin, so whitehat cannot block an address here; nothing was changed. Install nftables (the package is called nftables) and try again")

// linuxFirewall picks nft when it is installed, else iptables. The same
// choice is made every time, so rules are always looked for where they were
// made, as long as nobody installs nft between a block and its undo.
func linuxFirewall() (firewall, error) {
	nft, err := firstBinary(nftPaths)
	if err != nil {
		return nil, err
	}
	if nft != "" {
		return nftFirewall{bin: nft, run: execRun}, nil
	}
	ipt, err := firstBinary(iptPaths)
	if err != nil {
		return nil, err
	}
	if ipt != "" {
		return iptFirewall{bin: ipt, run: execRun}, nil
	}
	return nil, errNoFirewall
}

// procGateways reads the default gateways from /proc/net/route: no command
// is needed.
func procGateways(context.Context) ([]netip.Addr, error) {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil, fmt.Errorf("could not read the routing table: %w", err)
	}
	return parseProcRoute(string(b), binary.NativeEndian)
}

func (local) system() (unixSystem, error) {
	if !isRoot() {
		return unixSystem{}, errNotRoot
	}
	fw, err := linuxFirewall()
	if err != nil {
		return unixSystem{}, err
	}
	return unixSystem{fw: fw, root: isRoot, own: ownPrefixes, gateways: procGateways}, nil
}

func (l local) Look(ctx context.Context) (Facts, error) {
	s, err := l.system()
	if err != nil {
		return Facts{}, err
	}
	return s.Look(ctx)
}

func (l local) Add(ctx context.Context, addr netip.Addr, in, out string) error {
	if err := checkAdd(addr, in, out); err != nil {
		return err
	}
	s, err := l.system()
	if err != nil {
		return err
	}
	return s.Add(ctx, addr, in, out)
}

func (l local) Remove(ctx context.Context, names []string) error {
	if len(names) == 0 {
		return nil
	}
	if err := checkNames(names); err != nil {
		return err
	}
	s, err := l.system()
	if err != nil {
		return err
	}
	return s.Remove(ctx, names)
}
