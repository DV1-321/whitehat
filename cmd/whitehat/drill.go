package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/drill"
)

// cmdDrill is "whitehat drill": a made-up attack passed through the live
// watch's check, the assessment, the case file and the agent's list, to see
// that each still notices (see internal/drill). It reaches no host and
// changes nothing on this computer; with -env it reads that folder to say what
// the real inventories could not show, and writes the one record of the drill
// there.
func cmdDrill(args []string) error {
	fs := flag.NewFlagSet("drill", flag.ExitOnError)
	env := fs.String("env", "", "environment folder: also say what its real inventories could not show, and keep the record of this drill there")
	fs.Parse(args)
	dir := ""
	if *env != "" {
		var err error
		if dir, err = filepath.Abs(*env); err != nil {
			return err
		}
		if _, err := os.Stat(filepath.Join(dir, "CHARTER.md")); err != nil {
			return fmt.Errorf("there is no charter in %s. Is -env the right folder?", dir)
		}
	}
	r := drill.Run(dir, time.Now().UTC())
	fmt.Print(r.Text())
	if dir != "" {
		if err := agent.SaveDrill(dir, r.Record(Version)); err != nil {
			return err
		}
	}
	if n := len(r.Failed()); n > 0 {
		return fmt.Errorf("the drill failed in %d part(s)", n)
	}
	return nil
}
