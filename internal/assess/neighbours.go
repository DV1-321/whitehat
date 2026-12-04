package assess

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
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

// The finding is filed under the first host that saw one of them, so that
// the owner can answer it like any other; it speaks for the whole network.
func (r *run) neighbours() {
	known := map[string]bool{}
	for _, h := range r.in.Charter.Hosts {
		if h.Address != "" {
			known[h.Address] = true
		}
	}
	for _, s := range r.in.Snapshots {
		for _, row := range s.Rows("interface_addresses") {
			known[row["address"]] = true
		}
	}
	seen := map[string]*neighbour{}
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
		found := 0
		for _, row := range s.Rows("arp_cache") {
			addr, mac := strings.TrimSpace(row["address"]), deviceMAC(row["mac"])
			if mac == "" || !lanAddr(addr) || known[addr] {
				continue
			}
			addr = net.ParseIP(addr).To4().String()
			found++
			n := seen[addr]
			if n == nil {
				n = &neighbour{addr: addr, mac: mac}
				seen[addr] = n
			}
			n.seenBy = append(n.seenBy, h.Name)
		}
		if found == 0 {
			r.check(h.Name, "other devices", "pass", "every device this host had just talked to on its network is in the charter or has an inventory")
			continue
		}
		r.check(h.Name, "other devices", "fail", fmt.Sprintf("%s on its network not in the charter", plural(found, "device", "devices")))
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
	var lines []string
	for i, n := range list {
		if i == maxNeighbours {
			lines = append(lines, fmt.Sprintf("and %d more", len(list)-i))
			break
		}
		line := fmt.Sprintf("%s (hardware address %s), seen by %s", n.addr, n.mac, strings.Join(uniq(n.seenBy), ", "))
		if randomMAC(n.mac) {
			line += "; the hardware address is one the device made up, as phones and tablets do"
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
	})
}
