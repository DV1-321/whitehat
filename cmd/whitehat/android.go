package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/safefile"
	"whitehat/internal/wording"
)

// cmdCollectAndroid reads a phone over adb. A person starts it, with the phone
// on a cable, and approves this computer on the phone's screen. The commands
// it can run are compiled in (collect.AndroidPack); all of them read.
func cmdCollectAndroid(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("collect-android", flag.ExitOnError)
	host := fs.String("host", "", "the phone's name in the charter (default with -env: the only host with collector adb)")
	env := fs.String("env", "", "environment folder (holds CHARTER.md); the snapshot is written into its inventory folder")
	out := fs.String("o", "", "output file (default: <env>/inventory/<host>-<UTC time>.json, or the current folder without -env; - for stdout)")
	adb := fs.String("adb", "", "path to adb (default: next to this program, then PATH)")
	serial := fs.String("serial", "", "which device, when more than one is attached (as \"adb devices\" prints it)")
	timeout := fs.Duration("timeout", 60*time.Second, "time limit for each command")
	wait := fs.Duration("wait", 2*time.Minute, "how long to wait for the phone and for your approval on its screen")
	unsafe := fs.Bool("allow-unsafe-adb", false, "run as administrator even if a non-administrator could replace adb (testing only)")
	list := fs.Bool("list", false, "print every command this collector can run and exit")
	parse(fs, args)

	if *list {
		fmt.Println("Each line runs as \"adb -s <device> shell <command>\". Nothing else can run.")
		fmt.Println()
		for _, c := range collect.AndroidPack {
			fmt.Printf("%s: %s\n  %s\n\n", c.Table, c.Why, c.Shell)
		}
		fmt.Printf("Properties kept from getprop:\n  %s\n", strings.Join(collect.AndroidProps, "\n  "))
		return nil
	}
	name := strings.ToLower(*host)
	dir := ""
	if *env != "" {
		c, err := charter.Load(filepath.Join(*env, "CHARTER.md"))
		if err != nil {
			return err
		}
		if name == "" {
			var phones []string
			for _, h := range c.Hosts {
				if h.Collector == "adb" {
					phones = append(phones, h.Name)
				}
			}
			if len(phones) != 1 {
				return fmt.Errorf("the charter has %d hosts with collector adb; pass -host <name>", len(phones))
			}
			name = phones[0]
		}
		h, ok := c.Host(name)
		if !ok || h.Collector != "adb" {
			return fmt.Errorf("%q is not a host with os android and collector adb in the charter. Add it to the Hosts table, for example:\n    | %s | my phone | android | medium | adb | |", name, name)
		}
		name = h.Name
		dir = filepath.Join(*env, "inventory")
	}
	if name == "" {
		return errors.New("pass -host <the phone's name in the charter>, or -env <environment folder>")
	}

	fmt.Fprintln(os.Stderr, "whitehat collect-android: read-only inventory of a phone over adb")
	s, err := collect.RunAndroid(ctx, collect.AndroidOptions{
		AdbPath: *adb, Serial: *serial, Host: name, Timeout: *timeout, Wait: *wait,
		AllowUnsafe: *unsafe, Version: Version, Stderr: os.Stderr,
	})
	if err != nil {
		return err
	}
	path := *out
	if path == "" {
		path = fmt.Sprintf("%s-%s.json", s.Host, s.CollectedAt.Format("20060102T150405Z"))
		if dir != "" {
			if err := safefile.MkdirAll(dir, 0o750); err != nil {
				return err
			}
			path = filepath.Join(dir, path)
		}
	}
	if err := s.Save(path); err != nil {
		return err
	}
	if path != "-" {
		fmt.Fprintf(os.Stderr, "wrote %s (host %s, %d tables)\n", path, s.Host, len(s.Tables))
	}
	fmt.Fprintln(os.Stderr, "\nNow switch USB debugging off on the phone: Settings > Developer options > USB debugging.")
	if *env != "" {
		fmt.Fprintf(os.Stderr, "Then: whitehat assess -env %s\n", wording.Arg(*env))
	}
	return nil
}
