package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/report"
)

// cmdSBOM is "whitehat sbom": it writes a software bill of materials for
// each host of the charter, from the newest inventory of that host. It reads
// files in the environment folder and writes into its sbom folder; it reaches
// no host and nothing on the internet.
func cmdSBOM(args []string) error {
	fs := flag.NewFlagSet("sbom", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	host := fs.String("host", "", "only this host of the charter")
	parse(fs, args)
	if *env == "" {
		return fmt.Errorf("sbom needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	list, err := report.SyncSBOM(dir, *host, Version, time.Now().UTC())
	if err != nil {
		return err
	}
	if len(list) == 0 {
		if *host != "" {
			return fmt.Errorf("no inventory of a host %q of the charter is in %s", *host, filepath.Join(dir, "inventory"))
		}
		fmt.Fprintln(os.Stderr, "No host of the charter has an inventory yet, so there is nothing to list.")
		return nil
	}
	for _, s := range list {
		state := "unchanged"
		if s.Written {
			state = "written"
		}
		fmt.Fprintf(os.Stderr, "%s: %d components, %s\n", s.Host, s.Components, state)
		fmt.Println(s.File)
	}
	fmt.Fprintln(os.Stderr, "CycloneDX 1.5. It lists what the collector can see installed, and the Go modules inside the programs it read. A program unpacked into a folder, and most libraries inside other programs, are in no list.")
	return nil
}
