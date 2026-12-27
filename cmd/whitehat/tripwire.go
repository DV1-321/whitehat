package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/contain"
	"whitehat/internal/decoyport"
	"whitehat/internal/locker"
	"whitehat/internal/notify"
	"whitehat/internal/remediate"
	"whitehat/internal/watch"
	"whitehat/internal/wording"
)

// evidence writes one entry into the evidence record of dir (internal/locker)
// and returns the anchor of the record as it then ends, or "" when nothing
// could be written. A record found damaged is said once, on the terminal,
// before the entry that notes it is added.
func evidence(dir, kind string, facts map[string]string, files []string) string {
	if _, problem := locker.Verify(dir); problem != "" {
		fmt.Fprintln(os.Stderr, "whitehat: THE EVIDENCE RECORD DOES NOT VERIFY: "+problem+". The new entry says so.")
	}
	h, err := locker.Append(dir, kind, facts, files, time.Now().UTC())
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat: the evidence record could not be written:", err)
	}
	return locker.Anchor(h)
}

// watchEvidence turns an alert of the live watch into the facts of an entry.
func watchEvidence(a watch.Alert) map[string]string {
	facts := map[string]string{"host": a.Host, "level": strconv.Itoa(a.Level), "new": strings.Join(a.New, ", "), "alarm": strings.Join(a.Alarm, ", ")}
	for i, s := range a.Signs {
		if i == 16 {
			facts["signs_left_out"] = strconv.Itoa(len(a.Signs) - i)
			break
		}
		facts["sign_"+strconv.Itoa(i+1)] = s.Key + ": " + s.Detail
	}
	return facts
}

// cmdEvidence is "whitehat evidence": it says whether the evidence record of
// an environment folder still holds together, and whether an anchor from a
// message on the owner's phone is still in it. It reads and changes nothing.
func cmdEvidence(args []string) error {
	fs := flag.NewFlagSet("evidence", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	anchor := fs.String("anchor", "", "the 16 characters after \"Evidence anchor:\" in a message whitehat sent you: say whether the record still holds the entry it names")
	parse(fs, args)
	if *env == "" {
		return errors.New("evidence needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	h, problem := locker.Verify(*env)
	file := filepath.Join(*env, locker.Dir, locker.ChainName)
	switch {
	case problem != "":
		fmt.Println("THE EVIDENCE RECORD DOES NOT VERIFY: " + problem + ".")
		fmt.Println("The record is " + file + ". Keep it as it is; the next entry whitehat writes will say what was found.")
	case h.Empty():
		fmt.Println("No evidence record yet: no tripwire has fired in this folder.")
	default:
		fmt.Printf("The evidence record has %d entries and every line follows the one before it.\n", h.Seq+1)
		fmt.Println("It ends at anchor " + locker.Anchor(h) + ". The record is " + file)
		fmt.Println("This says nobody damaged it carelessly. Somebody who can write this folder could have rewritten all of it; only an anchor already on your phone, and the copy another host of yours keeps, show that.")
	}
	if *anchor != "" {
		a := strings.ToLower(strings.TrimSpace(*anchor))
		if !locker.ValidAnchor(a) {
			return errors.New("an anchor is 16 characters, 0-9 and a-f")
		}
		if seq, ok := locker.Find(*env, a); ok {
			fmt.Printf("Anchor %s is entry %d of this record: the record up to that entry is the one the message was sent about.\n", a, seq+1)
		} else {
			fmt.Printf("ANCHOR %s IS NOT IN THIS RECORD. Either the record was rewritten or replaced after that message, or the message came from another computer or folder.\n", a)
		}
	}
	return nil
}

// neverBlock is every address the charter names: no host of the owner's is
// blocked, whoever seems to be calling from it.
func neverBlock(c *charter.Charter) []netip.Prefix {
	var out []netip.Prefix
	for _, h := range c.Hosts {
		if a, err := netip.ParseAddr(h.Address); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// cmdContain is "whitehat contain": a person blocks one address at the
// firewall of this computer, or takes the block off. Only the live watch blocks
// by itself, and only a listed attacker address under containment: auto. See
// internal/contain for what it refuses.
func cmdContain(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("contain", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (holds CHARTER.md; the record is kept here)")
	block := fs.String("block", "", "block this IPv4 address at this computer's firewall, in both directions")
	keep := fs.Duration("for", 0, "with -block: how long the block lasts, for example 24h (whitehat's hourly task takes it off then, or `whitehat contain -expire`); 0: until undone")
	undo := fs.String("undo", "", "take the block off this address")
	undoAll := fs.Bool("undo-all", false, "take off every block whitehat recorded")
	expire := fs.Bool("expire", false, "take off the blocks whose time is up")
	adopt := fs.Bool("adopt", false, "take block rules of whitehat's that the record lost back into the record, so that -undo can remove them")
	status := fs.Bool("status", false, "say what is blocked, by the record and by the firewall; changes nothing")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	parse(fs, args)
	if *env == "" {
		return errors.New("contain needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	now := time.Now().UTC()
	show := func(st contain.State) {
		for _, e := range st.Blocks {
			how, until := "NOT confirmed in the firewall", "until undone"
			if e.Confirmed {
				how = "blocked"
			}
			if e.Until != nil {
				until = "until " + e.Until.Local().Format("2006-01-02 15:04")
			}
			fmt.Printf("  %-15s %s, %s (since %s)\n", e.Address, how, until, e.At.Local().Format("2006-01-02 15:04"))
		}
		for _, n := range st.Notes {
			fmt.Println("  note: " + n)
		}
	}
	needAdmin := func() error {
		if collect.Elevated() {
			return nil
		}
		return needsAdmin("changing this computer's firewall needs administrator rights", fs, map[string]string{"env": wholePath(*env)})
	}
	switch {
	case *status:
		fmt.Println("Asking the firewall; this can take half a minute.")
		st, err := contain.Status(ctx, *env, nil)
		if len(st.Blocks) == 0 && err == nil {
			fmt.Println("whitehat blocks no address on this computer.")
		}
		show(st)
		return err
	case *block != "":
		c, err := charter.Load(filepath.Join(*env, "CHARTER.md"))
		if err != nil {
			return err
		}
		if !c.Rules.ContainAllowed() {
			return errors.New("the charter does not allow it. To let whitehat block an address when you ask, run: whitehat alone -rules containment=allowed")
		}
		if err := sealGate(*env); err != nil {
			return err
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(*block))
		if err != nil {
			return errors.New("-block takes one IPv4 address, like 192.168.1.50")
		}
		switch {
		case *keep < 0:
			return errors.New("-for is how long the block lasts, so it cannot be less than nothing: give a time such as 24h, or leave -for out to keep the block until it is undone")
		case *keep > 30*24*time.Hour:
			return errors.New("-for is at most 720h (30 days)")
		}
		if err := needAdmin(); err != nil {
			return err
		}
		if !*yes {
			fmt.Printf("This stops THIS computer from talking to %s, in both directions, until you take the block off.\nThe address a connection came from can be forged: be sure this is not a device of yours.\nType CONTAIN to go ahead: ", addr)
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if strings.TrimSpace(line) != "CONTAIN" {
				return errors.New("not confirmed; nothing was changed")
			}
		}
		fmt.Println("Changing the firewall; this can take a minute or two.")
		defer remediate.Hold(ctx)()
		st, err := contain.Block(ctx, *env, addr, contain.Options{Never: neverBlock(c), For: *keep}, now)
		show(st)
		if err != nil {
			return err
		}
		until := blockedUntil(st, addr)
		detail := "blocked in both directions until you take it off"
		if !until.IsZero() {
			detail = "blocked in both directions until " + until.UTC().Format("2006-01-02 15:04 UTC")
		}
		noteBlock(*env, now, addr, thisHost(*env, now), detail, "asked", until)
		evidence(*env, "contain", map[string]string{"action": "block", "address": addr.String(), "already": strconv.FormatBool(st.Already)}, []string{filepath.Join(*env, contain.FileName)})
		if st.Already {
			fmt.Printf("%s was blocked already.\n", addr)
		} else {
			fmt.Printf("%s is blocked. To take it off: whitehat contain -env %s -undo %s\n", addr, wording.Arg(*env), addr)
		}
		return nil
	case *undo != "" || *undoAll:
		var one *netip.Addr
		if *undo != "" {
			a, err := netip.ParseAddr(strings.TrimSpace(*undo))
			if err != nil {
				return errors.New("-undo takes one IPv4 address, like 192.168.1.50")
			}
			one = &a
		}
		if err := needAdmin(); err != nil {
			return err
		}
		fmt.Println("Changing the firewall; this can take a minute or two.")
		defer remediate.Hold(ctx)()
		st, err := contain.Undo(ctx, *env, one, nil, now)
		for _, a := range st.Gone {
			remediate.LogUnblocked(*env, now, a.String(), thisHost(*env, now))
		}
		show(st)
		if err != nil {
			return err
		}
		evidence(*env, "contain", map[string]string{"action": "undo", "address": *undo}, []string{filepath.Join(*env, contain.FileName)})
		fmt.Println("The block is off, and the live watch does not make it again by itself until you block the address again.")
		return nil
	case *expire:
		if err := needAdmin(); err != nil {
			return err
		}
		gone, err := endDue(ctx, *env, now)
		for _, a := range gone {
			fmt.Printf("The block on %s was due and is off.\n", a)
		}
		if err == nil && len(gone) == 0 {
			fmt.Println("No block is due.")
		}
		return err
	case *adopt:
		st, err := contain.Adopt(ctx, *env, nil, now)
		show(st)
		return err
	}
	return errors.New("usage: whitehat contain -env <folder> -block <address> [-for 24h] | -undo <address> | -undo-all | -expire | -adopt | -status")
}

// cmdDecoyPort is "whitehat decoyport": it listens on a port nothing of the
// owner's has a reason to connect to, and writes down and tells who does. It
// runs until stopped, and only while the charter says decoy_port: listen.
// See internal/decoyport for what it never does.
func cmdDecoyPort(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("decoyport", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (holds CHARTER.md; the trips and the heartbeat are kept here)")
	ports := fs.String("ports", "", "the ports to listen on, at most 3, separated by commas, from: "+portWords(decoyport.Ports()))
	pop := fs.Bool("popup", false, "show a Windows message box when somebody connects")
	status := fs.Bool("status", false, "say whether a decoy port is running here and list its recent trips, then exit")
	parse(fs, args)
	if *env == "" {
		return errors.New("decoyport needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	if *status {
		st, err := decoyport.LoadStatus(*env)
		switch {
		case errors.Is(err, os.ErrNotExist):
			fmt.Println("No decoy port has run in this folder.")
			return nil
		case err != nil:
			return err
		case decoyport.Running(st, time.Now().UTC()):
			fmt.Printf("A decoy port is running (since %s) on %s, ports %s.\n", st.Since.Local().Format("2006-01-02 15:04"), strings.Join(st.Addresses, ", "), intWords(st.Ports))
		default:
			fmt.Printf("No decoy port is running now. The last one was seen %s.\n", st.At.Local().Format("2006-01-02 15:04"))
		}
		fmt.Printf("Connections: %d. Trips written: %d. Refused over a limit: %d.\n", st.Connections, st.Trips, st.Refused)
		trips, dropped, err := decoyport.ReadTrips(*env, 20)
		for _, t := range trips {
			fmt.Printf("  %s  from %-15s to port %d (%d bytes sent)\n", t.At.Local().Format("2006-01-02 15:04:05"), t.Source, t.Port, t.Bytes)
		}
		if dropped > 0 {
			fmt.Printf("  %d lines of the trip log were not readable and were left out.\n", dropped)
		}
		return err
	}
	var want []uint16
	for _, p := range splitList(*ports) {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return fmt.Errorf("%q is not a port", p)
		}
		want = append(want, uint16(n))
	}
	if err := decoyport.CheckPorts(want); err != nil {
		return err
	}
	charterPath := filepath.Join(*env, "CHARTER.md")
	allowed := func() bool {
		c, err := charter.Load(charterPath)
		return err == nil && c.Rules.DecoyPort == "listen"
	}
	if _, err := charter.Load(charterPath); err != nil {
		return err
	}
	if !allowed() {
		return errors.New("the charter does not allow it. Add the row \"| decoy_port | listen |\" to the Rules table in CHARTER.md")
	}
	if err := sealGate(*env); err != nil {
		return err
	}
	addrs, err := decoyport.LocalAddrs()
	if err != nil {
		return err
	}
	var where []string
	for _, a := range addrs {
		where = append(where, a.String())
	}
	fmt.Printf("whitehat decoyport: listening on %s, ports %s. Nothing a caller sends is read as words or answered. Stop with Ctrl+C.\n", strings.Join(where, ", "), portWords(want))
	fmt.Println("Other computers reach it only if this computer's firewall lets them in on those ports; see docs/HARDENING.md.")
	srv := &decoyport.Server{
		Env: *env, Ports: want, Version: Version, Allowed: allowed,
		OnTrip: func(t decoyport.Trip) {
			fmt.Printf("%s TRIP: %s connected to decoy port %d\n", t.At.Local().Format("15:04:05"), t.Source, t.Port)
			anchor := evidence(*env, "decoy-port", map[string]string{"source": t.Source, "port": strconv.Itoa(t.Port), "bytes": strconv.Itoa(t.Bytes), "sha256": t.SHA256},
				[]string{filepath.Join(*env, decoyport.LogName)})
			tellAwayAnchored(ctx, *env, notify.Attack, 0, anchor)
			if *pop {
				messageBox("whitehat: a decoy port was tried", "Something on your network connected to a decoy port on this computer, which nothing of yours has a reason to do. The network was NOT cut and nothing was blocked. See who: whitehat decoyport -status")
			}
		},
	}
	return srv.Run(ctx)
}

func portWords(ports []uint16) string {
	var s []string
	for _, p := range ports {
		s = append(s, strconv.Itoa(int(p)))
	}
	return strings.Join(s, ", ")
}

func intWords(n []int) string {
	var s []string
	for _, p := range n {
		s = append(s, strconv.Itoa(p))
	}
	return strings.Join(s, ", ")
}
