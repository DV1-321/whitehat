package assess

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/badaddr"
	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// badLookBack is how far back the kept inventories are searched.
const badLookBack = 30 * 24 * time.Hour

// badMost is how many listed addresses one host gets a finding each; more
// than that are named in the last one.
const badMost = 20

// contact is what the kept inventories of one host say about one listed
// address.
type contact struct {
	hit         badaddr.Hit
	first, last time.Time
	seen        int // inventories that recorded it
	procs       []string
	ports       []string
	ev          []string
}

// knownBad searches the connections that every kept inventory of a host
// recorded, up to 30 days back, for an address on a public list of known
// attacker addresses (internal/badaddr): botnet command servers and ranges
// taken over by criminals. Each address found is a finding of its own. The
// search goes back only as far as inventories with connections are kept: to
// the version of whitehat that began to read them, and no further than 30
// days. The live watch checks the connections every minute in between.
//
// An address in a range of hijacked networks that connected to a port the
// host offers beyond itself, in the same inventory, gets no finding: a
// computer that offers something on the internet is reached by scanners
// every day, and some come from those ranges. The check's note counts them.
// A botnet's command server is a finding whichever way it came.
func (r *run) knownBad(h charter.Host, s *snapshot.Snapshot) {
	const name = "known attacker addresses"
	if r.in.BadAddr.Len() == 0 {
		if s.Has("connections") {
			r.check(h.Name, name, "skip", "the lists of known attacker addresses are not downloaded; run: whitehat feeds update")
		}
		return
	}
	snaps := []*snapshot.Snapshot{s}
	for _, p := range r.in.History[h.Name] {
		if p != nil && p != s && p.File != s.File {
			snaps = append(snaps, p)
		}
	}
	found := map[netip.Addr]*contact{}
	visitors := map[string]map[netip.Addr]bool{} // port -> scanners that reached it
	read := 0
	var since time.Time
	for _, sn := range snaps {
		if !sn.Has("connections") || s.CollectedAt.Sub(sn.CollectedAt) > badLookBack || sn.CollectedAt.After(s.CollectedAt) {
			continue
		}
		read++
		if since.IsZero() || sn.CollectedAt.Before(since) {
			since = sn.CollectedAt
		}
		ev := r.connEv(sn, sn == s)
		served := offeredPorts(sn)
		for _, row := range sn.Rows("connections") {
			a, err := netip.ParseAddr(strings.TrimSpace(row["remote_address"]))
			if err != nil {
				continue
			}
			hit, ok := r.in.BadAddr.Match(a)
			if !ok {
				continue
			}
			if port := row["local_port"]; hit.Source != "feodo" && row["protocol"] == "6" && served[port] {
				if visitors[port] == nil {
					visitors[port] = map[netip.Addr]bool{}
				}
				visitors[port][hit.Address] = true
				continue
			}
			c := found[hit.Address]
			if c == nil {
				c = &contact{hit: hit, first: sn.CollectedAt, last: sn.CollectedAt}
				found[hit.Address] = c
			}
			if sn.CollectedAt.Before(c.first) {
				c.first = sn.CollectedAt
			}
			if sn.CollectedAt.After(c.last) {
				c.last = sn.CollectedAt
			}
			if !slices.Contains(c.ev, ev) {
				c.ev = append(c.ev, ev)
				c.seen++
			}
			c.procs = addOnce(c.procs, procName(row), 5)
			c.ports = addOnce(c.ports, row["remote_port"], 5)
		}
	}
	if read == 0 {
		return // no kept inventory reads the connections yet
	}
	span := fmt.Sprintf("%s since %s", plural(read, "inventory", "inventories"), since.UTC().Format("2006-01-02"))
	scans := scannersSaid(visitors)
	if len(found) == 0 {
		r.check(h.Name, name, "pass", span+": no connection to an address on the lists ("+r.listsSaid()+")"+scans)
		return
	}
	addrs := make([]netip.Addr, 0, len(found))
	for a := range found {
		addrs = append(addrs, a)
	}
	// Botnet command servers first, then by address.
	sort.Slice(addrs, func(i, j int) bool {
		fi, fj := found[addrs[i]].hit.Source == "feodo", found[addrs[j]].hit.Source == "feodo"
		if fi != fj {
			return fi
		}
		return addrs[i].Less(addrs[j])
	})
	var rest []string
	for i, a := range addrs {
		if i >= badMost {
			rest = append(rest, a.String())
			continue
		}
		r.add(r.badFinding(h, s, found[a], span))
	}
	note := fmt.Sprintf("%s: %s on the lists", span, plural(len(found), "address", "addresses"))
	if len(rest) > 0 {
		note += "; without a finding of their own: " + strings.Join(rest, ", ")
	}
	r.check(h.Name, name, "fail", note+scans)
}

// offeredPorts is the TCP ports an inventory shows listening beyond the computer
// itself.
func offeredPorts(s *snapshot.Snapshot) map[string]bool {
	out := map[string]bool{}
	for _, row := range s.Rows("listening_ports") {
		port, a := row["port"], strings.TrimSpace(row["address"])
		if row["protocol"] == "6" && port != "" && port != "0" && !strings.HasPrefix(a, "127.") && a != "::1" {
			out[port] = true
		}
	}
	return out
}

// scannersSaid is, for the check's note, the addresses in ranges of hijacked
// networks that connected to ports the host offers; "" when none did.
func scannersSaid(visitors map[string]map[netip.Addr]bool) string {
	if len(visitors) == 0 {
		return ""
	}
	ports := make([]string, 0, len(visitors))
	who := map[netip.Addr]bool{}
	for p, from := range visitors {
		ports = append(ports, p)
		for a := range from {
			who[a] = true
		}
	}
	n := len(who)
	sort.Slice(ports, func(i, j int) bool {
		a, _ := strconv.Atoi(ports[i])
		b, _ := strconv.Atoi(ports[j])
		return a < b
	})
	return fmt.Sprintf("; %s in ranges of hijacked networks connected to %s this host offers (%s): scanners from the internet, which reach every port open to it, so no finding",
		plural(n, "address", "addresses"), map[bool]string{true: "a port", false: "ports"}[len(ports) == 1], strings.Join(ports, ", "))
}

// badFinding is the finding for one listed address a host talked to.
func (r *run) badFinding(h charter.Host, s *snapshot.Snapshot, c *contact, span string) Finding {
	a := c.hit.Address.String()
	sev, list := "high", "on Spamhaus's DROP list, in the range "+c.hit.Range.String()
	if c.hit.Detail != "" {
		list += " (" + c.hit.Detail + ")"
	}
	list += ": a range taken over by criminals, from which no ordinary service is offered"
	if c.hit.Source == "feodo" {
		sev, list = "critical", "on abuse.ch's Feodo Tracker list of botnet command servers"
		if c.hit.Detail != "" {
			list += ", as a server of " + c.hit.Detail
		}
	}
	key := c.hit.Source
	if key == "drop" && c.hit.Address.Is6() {
		key = "drop6"
	}
	listEv := r.feedEv(key, "list:"+key, "the list of known attacker addresses "+key+", as whitehat downloaded it")
	when := c.last.UTC().Format("2006-01-02 15:04 UTC")
	if c.seen > 1 {
		when = fmt.Sprintf("in %d inventories between %s and %s", c.seen, c.first.UTC().Format("2006-01-02"), c.last.UTC().Format("2006-01-02"))
	} else {
		when = "in the inventory of " + when
	}
	procs := "a program"
	if len(c.procs) > 0 {
		procs = strings.Join(c.procs, ", ")
	}
	detail := fmt.Sprintf("%s on %s had a connection to %s (port %s) %s. %s is %s. whitehat looked through %s, which is as far back as it keeps them.",
		procs, h.Name, a, strings.Join(c.ports, ", "), when, a, list, span)
	block := "whitehat contain -env <folder> -block " + a
	if s.Platform != "windows" {
		block = "sudo " + block
	}
	rec := "Treat " + h.Name + " as possibly infected until you know why. Find the program (" + procs + ") and where it came from, and run a full scan with your antivirus. " +
		"Stop it from reaching that address again: "
	var fixes []Fix
	if s.Platform == "windows" && c.hit.Address.Is4() {
		fixes = []Fix{{"block-address", a}}
		rec += "press Fix this (first allow it once: whitehat alone -rules containment=allowed), or run from a window opened as administrator: " + block + "."
	} else if c.hit.Address.Is4() {
		rec += "run: " + block + " (the charter must say containment: allowed)."
	} else {
		rec += "whitehat blocks IPv4 addresses only; block it in your router or firewall."
	}
	rec += " A lone connection from a web browser can come from an advertisement or a link; a program that keeps reaching it is the sign to act on."
	return Finding{
		Key: "badaddr/" + h.Name + "/" + a, Host: h.Name, Category: "known-bad", Skill: "incident-response",
		Severity:       bump(sev, h.Criticality, "critical"),
		Title:          fmt.Sprintf("%s was in contact with %s, an address on a list of known attackers", h.Name, a),
		Detail:         detail,
		Recommendation: rec,
		Evidence:       append(append([]string{}, c.ev...), listEv),
		Facts:          map[string]string{"address": a, "list": c.hit.Source, "range": c.hit.Range.String(), "first": c.first.UTC().Format(time.RFC3339), "last": c.last.UTC().Format(time.RFC3339)},
		Substance:      []string{"in contact with " + a + ", on the list " + c.hit.Source},
		Fixes:          fixes,
		// Blocking keeps the program from reaching the address again; it does
		// not take the program away.
		FixesPartial: len(fixes) > 0,
	}
}

// connEv is the evidence for the connections of one kept inventory.
func (r *run) connEv(sn *snapshot.Snapshot, newest bool) string {
	if newest {
		return r.snapEv(sn, "connections")
	}
	return r.evidence(Evidence{
		ID: "snap:" + sn.Host + ":connections:" + sn.CollectedAt.UTC().Format("20060102T150405Z"), Kind: "snapshot",
		Summary: fmt.Sprintf("connections on %s, collected %s (%d rows)", sn.Host, sn.CollectedAt.Format("2006-01-02 15:04 UTC"), len(sn.Tables["connections"].Rows)),
		Source:  sn.File, Retrieved: sn.CollectedAt.Format(time.RFC3339), SHA256: sn.SHA256,
	})
}

// listsSaid says what the lists held, for the check's note.
func (r *run) listsSaid() string {
	var parts []string
	for _, src := range r.in.BadAddr.Sources() {
		if src.Loaded {
			parts = append(parts, fmt.Sprintf("%s %d", src.Key, src.Entries))
		}
	}
	return strings.Join(parts, ", ")
}

// procName is the program of a connection: its name, or the last part of
// its path.
func procName(row map[string]string) string {
	if n := strings.TrimSpace(row["process"]); n != "" {
		return firstN(n, 60)
	}
	if p := strings.TrimSpace(row["process_path"]); p != "" {
		return firstN(filepath.Base(strings.ReplaceAll(p, `\`, "/")), 60)
	}
	return ""
}

// addOnce adds v to list unless it is empty, there already, or the list is
// full.
func addOnce(list []string, v string, most int) []string {
	if v == "" || len(list) >= most || slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}
