package assess

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"

	"whitehat/internal/snapshot"
)

// A computer keeps a short list of the devices it has just talked to on its
// own network (the ARP cache). The collector reads that list; it sends
// nothing onto the network to fill it. Here every address on it is compared
// with what the charter and the inventories already know. What is left is a
// device on the owner's network that whitehat does not check.
//
// The list is what the host happened to talk to in the last minutes. A quiet
// device is not on it, so an empty result does not mean there is no other
// device. And it is the host's own word: a host that was taken over can leave
// a device out.

var macRe = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// maxNeighbours bounds how many devices one finding lists.
const maxNeighbours = 40

type neighbour struct {
	addr, mac string
	seenBy    []string
	// plain: some host saw it as a device of its own; vm: the hosts that saw
	// it as a virtual machine of theirs beyond what they had before.
	plain bool
	vm    []string
}

// lanAddr reports whether a is a private IPv4 address a home or office
// network would use.
func lanAddr(a string) bool {
	ip := net.ParseIP(a).To4()
	if ip == nil {
		return false
	}
	return ip[0] == 10 || (ip[0] == 172 && ip[1]&0xf0 == 16) || (ip[0] == 192 && ip[1] == 168)
}

// deviceMAC returns the hardware address in one form, or "" when it is not
// one device's address (broadcast, multicast, incomplete).
func deviceMAC(m string) string {
	m = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(m), "-", ":"))
	if !macRe.MatchString(m) || m == "ff:ff:ff:ff:ff:ff" || m == "00:00:00:00:00:00" {
		return ""
	}
	// The lowest bit of the first byte marks an address for a group.
	if strings.ContainsRune("13579bdf", rune(m[1])) {
		return ""
	}
	return m
}

// randomMAC reports whether the address was made up by the device (the
// "locally administered" bit), as phones do for each network.
func randomMAC(m string) bool { return strings.ContainsRune("26ae", rune(m[1])) }

// hyperVMAC starts the hardware addresses Hyper-V gives to virtual machines
// and to a Windows computer's own virtual switches (WSL, Docker, the Default
// Switch).
const hyperVMAC = "00:15:5d"

// vSwitch is one of a Windows computer's own Hyper-V switches, an adapter
// Windows names "vEthernet (...)", with the network behind it.
type vSwitch struct {
	name string
	net  *net.IPNet
}

// isVEthernet reports whether an adapter is one of Hyper-V's switches.
func isVEthernet(name string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "vethernet")
}

// vSwitches lists a snapshot's Hyper-V switches whose network holds nothing
// else whitehat knows: no address in others (the charter's hosts and every
// other adapter in any inventory). A switch that carries the home network is
// not one, whatever it is named. Self-assigned (169.254) networks and
// networks wider than a /16 are not either.
func vSwitches(rows []map[string]string, others []net.IP) []vSwitch {
	var out []vSwitch
	for _, row := range rows {
		if !isVEthernet(row["friendly_name"]) {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(row["address"])).To4()
		mask := net.ParseIP(strings.TrimSpace(row["mask"])).To4()
		if ip == nil || mask == nil || ip[0] == 169 && ip[1] == 254 {
			continue
		}
		n := &net.IPNet{IP: ip.Mask(net.IPMask(mask)), Mask: net.IPMask(mask)}
		if ones, bits := n.Mask.Size(); bits == 0 || ones < 16 {
			continue
		}
		clash := false
		for _, o := range others {
			if n.Contains(o) {
				clash = true
				break
			}
		}
		if !clash {
			out = append(out, vSwitch{name: strings.TrimSpace(row["friendly_name"]), net: n})
		}
	}
	return out
}

// vmSwitch names the switch a neighbour sits behind when it is a virtual
// machine on this computer: Hyper-V's hardware address on both ends, at an
// address inside the network of one of the computer's own switches. "" when
// it is not one.
func vmSwitch(row map[string]string, mac string, sw []vSwitch) string {
	if !strings.HasPrefix(mac, hyperVMAC) || !strings.HasPrefix(deviceMAC(row["interface"]), hyperVMAC) {
		return ""
	}
	ip := net.ParseIP(strings.TrimSpace(row["address"])).To4()
	if ip == nil {
		return ""
	}
	for _, v := range sw {
		if v.net.Contains(ip) {
			return v.name
		}
	}
	return ""
}

// vmsBySwitch counts the virtual machines one snapshot shows behind each of
// the computer's switches.
func vmsBySwitch(s *snapshot.Snapshot, others []net.IP) map[string]int {
	all := append(append([]net.IP{}, others...), adapterAddrs(s)...)
	sw := vSwitches(s.Rows("interface_addresses"), all)
	out := map[string]int{}
	for _, row := range s.Rows("arp_cache") {
		if mac := deviceMAC(row["mac"]); mac != "" {
			if name := vmSwitch(row, mac, sw); name != "" {
				out[name]++
			}
		}
	}
	return out
}

// adapterAddrs lists the IPv4 addresses of a snapshot's adapters, Hyper-V's
// switches and loopback aside.
func adapterAddrs(s *snapshot.Snapshot) []net.IP {
	var out []net.IP
	for _, row := range s.Rows("interface_addresses") {
		if ip := net.ParseIP(strings.TrimSpace(row["address"])).To4(); ip != nil && !ip.IsLoopback() && !isVEthernet(row["friendly_name"]) {
			out = append(out, ip)
		}
	}
	return out
}

// vmCap holds, per switch, the most virtual machines any earlier snapshot of
// the host showed behind it. Nil when there is no history to go by: then
// every virtual machine is left out.
func (r *run) vmCap(host string, s *snapshot.Snapshot, others []net.IP) map[string]int {
	if r.in.History == nil {
		return nil
	}
	out := map[string]int{}
	for _, e := range r.in.History[host] {
		if !e.CollectedAt.Before(s.CollectedAt) || !e.Has("arp_cache") {
			continue
		}
		for name, n := range vmsBySwitch(e, others) {
			out[name] = max(out[name], n)
		}
	}
	return out
}

func (seen neighbours) saw(addr, mac, host, vm string) {
	addr = net.ParseIP(addr).To4().String()
	n := seen[addr]
	if n == nil {
		n = &neighbour{addr: addr, mac: mac}
		seen[addr] = n
	}
	n.seenBy = append(n.seenBy, host)
	if vm == "" {
		n.plain = true
	} else {
		n.vm = append(n.vm, "virtual machine on "+host+" behind "+vm)
	}
}

type neighbours map[string]*neighbour

// The finding is filed under the first host that saw one of them, so that
// the owner can answer it like any other; it speaks for the whole network.
//
// A Windows computer with WSL, Docker or Hyper-V talks to its own virtual
// machines over its own virtual switches, and they come back with new
// addresses each time they start. They are left out, but only as many behind
// each switch as the computer's earlier snapshots showed there: one more, or
// one behind a switch that never had one, is listed.
func (r *run) neighbours() {
	known := map[string]bool{}
	var others []net.IP
	for _, h := range r.in.Charter.Hosts {
		if h.Address != "" {
			known[h.Address] = true
			if ip := net.ParseIP(h.Address).To4(); ip != nil {
				others = append(others, ip)
			}
		}
	}
	for _, s := range r.in.Snapshots {
		for _, row := range s.Rows("interface_addresses") {
			known[row["address"]] = true
		}
		others = append(others, adapterAddrs(s)...)
	}
	seen := neighbours{}
	var evidence []string
	first := ""
	for _, h := range r.in.Charter.Hosts {
		s := r.in.Snapshots[h.Name]
		if s == nil || s.Platform == "android" {
			continue
		}
		if !s.Has("arp_cache") {
			r.check(h.Name, "other devices", "skip", "this inventory has no readable list of network neighbours: it was collected with an older whitehat, or the list could not be read")
			continue
		}
		found, skipped := r.neighboursOf(h.Name, s, known, others, seen)
		left := ""
		if skipped > 0 {
			left = fmt.Sprintf("; %s behind this computer's own virtual switches (WSL, Docker, Hyper-V) left out, no more than before", plural(skipped, "virtual machine", "virtual machines"))
		}
		if found == 0 {
			r.check(h.Name, "other devices", "pass", "every device this host had just talked to on its network is in the charter or has an inventory"+left)
			continue
		}
		r.check(h.Name, "other devices", "fail", fmt.Sprintf("%s on its network not in the charter", plural(found, "device", "devices"))+left)
		evidence = append(evidence, r.snapEv(s, "arp_cache"))
		if first == "" {
			first = h.Name
		}
	}
	if len(seen) == 0 {
		return
	}
	list := make([]*neighbour, 0, len(seen))
	for _, n := range seen {
		list = append(list, n)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := net.ParseIP(list[i].addr).To4(), net.ParseIP(list[j].addr).To4()
		return string(a) < string(b)
	})
	var lines, substance []string
	for i, n := range list {
		device := fmt.Sprintf("%s (hardware address %s)", n.addr, n.mac)
		if n.plain {
			substance = append(substance, device)
		}
		substance = append(substance, n.vm...)
		if i > maxNeighbours {
			continue
		}
		if i == maxNeighbours {
			lines = append(lines, fmt.Sprintf("and %d more", len(list)-i))
			continue
		}
		line := device + ", seen by " + strings.Join(uniq(n.seenBy), ", ")
		// whitehat does not read which device is the way out of the network,
		// so it can only say where routers are usually found.
		if strings.HasSuffix(n.addr, ".1") || strings.HasSuffix(n.addr, ".254") {
			line += "; routers usually have an address like this one, so it is probably yours"
		}
		if randomMAC(n.mac) {
			line += "; the hardware address is one the device made up, as phones and tablets do"
		}
		for _, v := range uniq(n.vm) {
			line += "; a " + v + ", one more than that switch had before"
		}
		lines = append(lines, line)
	}
	r.add(Finding{
		Key: "network/unlisted-devices", Host: first, Category: "network", Severity: "low",
		Title: fmt.Sprintf("%s on your network %s not in the charter", plural(len(list), "device", "devices"), map[bool]string{true: "is", false: "are"}[len(list) == 1]),
		Detail: "Your computers had just talked to these addresses on their own network, and neither the charter nor any inventory knows them. whitehat checks nothing on them. Most will be yours: the router, a printer, a television, a phone.\n- " +
			strings.Join(lines, "\n- ") +
			"\nThis comes from the list each computer keeps of the devices it talked to in the last minutes. whitehat sent nothing onto the network to find them, so a device that was quiet is not here.",
		Recommendation: "Find out what each one is; the device list of your router names most of them. Add the ones that are yours to the Hosts table of the charter, with their address and `collector` set to `none` (or set up a collector where one can run). An address you cannot place is a device on your network that you do not know: look for it before you trust the network.",
		Evidence:       uniq(evidence),
		Substance:      sortedUniq(substance),
	})
}

// neighboursOf adds what one host had just talked to on its network to seen.
// It returns how many devices it added and how many virtual machines it left
// out.
func (r *run) neighboursOf(host string, s *snapshot.Snapshot, known map[string]bool, others []net.IP, seen neighbours) (found, skipped int) {
	sw := vSwitches(s.Rows("interface_addresses"), others)
	type vm struct{ addr, mac string }
	vms := map[string][]vm{}
	for _, row := range s.Rows("arp_cache") {
		addr, mac := strings.TrimSpace(row["address"]), deviceMAC(row["mac"])
		if mac == "" || !lanAddr(addr) || known[addr] {
			continue
		}
		if name := vmSwitch(row, mac, sw); name != "" {
			vms[name] = append(vms[name], vm{addr, mac})
			continue
		}
		found++
		seen.saw(addr, mac, host, "")
	}
	if len(vms) == 0 {
		return found, 0
	}
	limits := r.vmCap(host, s, others)
	names := make([]string, 0, len(vms))
	for name := range vms {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if limits == nil || len(vms[name]) <= limits[name] {
			skipped += len(vms[name])
			continue
		}
		for _, v := range vms[name] {
			found++
			seen.saw(v.addr, v.mac, host, name)
		}
	}
	return found, skipped
}
