package contain

// What Linux and macOS share. This file has no build tag on purpose: the
// argument lists, the parsers and the order of the commands are tested on
// every system, Windows too, with recorded command output. Only the thin
// part that really runs a program (run_unix.go) and picks the firewall
// (contain_linux.go, contain_darwin.go) is built for Linux and macOS alone.
//
// These paths are tested against recorded output of nft, iptables and
// pfctl. Linux was tried once on a real firewall (see contain.go); the pf
// path is untried on a real Mac.

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// runFunc runs one program. argv[0] is the program's absolute path, fixed in
// this package; every other element is passed to it as one argument, as it
// is: no shell reads them and nothing joins them into a command line. stdin,
// when not empty, is written to the program's standard input. It returns what
// the program printed on its standard output and on its standard error, and
// an error in plain words when it did not run or did not succeed.
//
// The real one is execRun (run_unix.go); the tests give a recording fake.
type runFunc func(ctx context.Context, stdin string, argv ...string) (stdout, stderr string, err error)

// firewall is one way of blocking on Linux or macOS: nftables, iptables or
// pf. look fills Rules, Profiles, ProfilesOff, Group and Notes of Facts.
type firewall interface {
	look(ctx context.Context) (Facts, error)
	add(ctx context.Context, addr netip.Addr, in, out string) error
	remove(ctx context.Context, names []string) error
}

// errNotRoot is said before any program is started without root.
var errNotRoot = errors.New("reading and changing the firewall needs root on this computer; run whitehat with sudo")

// unixSystem is the System of Linux and macOS: a firewall, plus this
// computer's own addresses and default gateways.
type unixSystem struct {
	fw firewall
	// others are firewalls of this computer that whitehat does not block with
	// now but may have before: iptables, on a computer that got nft after an
	// address was blocked. Their rules of whitehat's are looked at and taken
	// away with the others, so a block is never forgotten where it was made.
	others   []firewall
	root     func() bool
	own      func() ([]netip.Prefix, error)
	gateways func(ctx context.Context) ([]netip.Addr, error)
}

func (u unixSystem) Look(ctx context.Context) (Facts, error) {
	if !u.root() {
		return Facts{}, errNotRoot
	}
	f, err := u.fw.look(ctx)
	if err != nil {
		return Facts{}, err
	}
	for _, o := range u.others {
		if of, err := o.look(ctx); err == nil && len(of.Rules) > 0 {
			f.Rules = append(f.Rules, of.Rules...)
			f.Notes = append(f.Notes, fmt.Sprintf("%d of whitehat's rules are in %s, made before whitehat blocked with %s; they count, and undoing a block takes them away there", len(of.Rules), of.Group, f.Group))
		}
	}
	if f.Own, err = u.own(); err != nil {
		return Facts{}, fmt.Errorf("could not read this computer's own addresses: %w", err)
	}
	if f.Gateways, err = u.gateways(ctx); err != nil {
		return Facts{}, fmt.Errorf("could not read this computer's default gateway: %w", err)
	}
	return f, nil
}

func (u unixSystem) Add(ctx context.Context, addr netip.Addr, in, out string) error {
	if err := checkAdd(addr, in, out); err != nil {
		return err
	}
	if !u.root() {
		return errNotRoot
	}
	return u.fw.add(ctx, addr, in, out)
}

func (u unixSystem) Remove(ctx context.Context, names []string) error {
	if len(names) == 0 {
		return nil
	}
	if err := checkNames(names); err != nil {
		return err
	}
	if !u.root() {
		return errNotRoot
	}
	if err := u.fw.remove(ctx, names); err != nil {
		return err
	}
	for _, o := range u.others {
		// Only a firewall that holds rules of whitehat's is changed: one
		// that cannot even be read keeps nothing of a block.
		if of, err := o.look(ctx); err != nil || len(of.Rules) == 0 {
			continue
		}
		if err := o.remove(ctx, names); err != nil {
			return err
		}
	}
	return nil
}

// checkAdd lets through only a plain IPv4 address with the two names that
// belong to it (an empty name is a direction left out). Each firewall checks
// again, next to its commands.
func checkAdd(addr netip.Addr, in, out string) error {
	if !addr.Is4() || (in != "" && in != ruleName("in", addr)) || (out != "" && out != ruleName("out", addr)) {
		return errors.New("refused: not an IPv4 address with its own rule names")
	}
	return nil
}

// checkNames lets through only names of the fixed form.
func checkNames(names []string) error {
	for _, n := range names {
		if _, _, ok := nameAddr(n); !ok {
			return fmt.Errorf("refused: %q is not a rule name of whitehat's", n)
		}
	}
	return nil
}

// namedAddrs is the addresses the names are for, each once, in order.
func namedAddrs(names []string) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, n := range names {
		if _, a, ok := nameAddr(n); ok && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// ownPrefixes is this computer's IPv4 addresses with their networks, from
// Go, not from a command.
func ownPrefixes() ([]netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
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
	return own, nil
}

// Route flags of /proc/net/route: the route is up, and goes through a gateway.
const (
	rtfUp      = 0x1
	rtfGateway = 0x2
)

// parseProcRoute reads Linux's /proc/net/route and returns the gateways of
// the default routes that are up. The kernel prints each address as the
// number it holds in memory, so order is the byte order of the computer
// (binary.NativeEndian); the tests pass binary.LittleEndian.
func parseProcRoute(text string, order binary.ByteOrder) ([]netip.Addr, error) {
	sc := bufio.NewScanner(strings.NewReader(text))
	if !sc.Scan() || !strings.HasPrefix(strings.TrimSpace(sc.Text()), "Iface") {
		return nil, errors.New("the routing table (/proc/net/route) could not be read: it does not start as it should")
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err1 := strconv.ParseUint(f[3], 16, 16)
		gw, err2 := strconv.ParseUint(f[2], 16, 32)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("the routing table (/proc/net/route) could not be read: %q", sc.Text())
		}
		if flags&(rtfUp|rtfGateway) != rtfUp|rtfGateway {
			continue
		}
		var b [4]byte
		order.PutUint32(b[:], uint32(gw))
		if a := netip.AddrFrom4(b); !a.IsUnspecified() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out, sc.Err()
}

// parseNetstatGateways reads what "netstat -rn -f inet" prints on macOS and
// returns the gateways of the default routes. A default route through an
// interface ("link#18") has no gateway address and is left out.
func parseNetstatGateways(text string) ([]netip.Addr, error) {
	header := false
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "Destination" {
			header = true
			continue
		}
		if f[0] != "default" || len(f) < 2 {
			continue
		}
		if a, err := netip.ParseAddr(f[1]); err == nil && a.Is4() && !a.IsUnspecified() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	if !header {
		return nil, errors.New("the routing table (netstat -rn) could not be read")
	}
	return out, nil
}
