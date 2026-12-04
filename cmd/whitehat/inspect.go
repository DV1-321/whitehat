package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"whitehat/internal/built"
)

// cmdInspect is "whitehat inspect": it reads what program files on this
// computer say about how they were built. It opens each file for reading and
// runs none; it reaches no host and nothing on the internet.
func cmdInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	mods := fs.Bool("modules", false, "also list the Go modules compiled into each program")
	fs.Parse(args)
	if fs.NArg() == 0 {
		return fmt.Errorf("inspect needs at least one program file")
	}
	failed := 0
	for _, a := range fs.Args() {
		p, err := filepath.Abs(a)
		if err != nil {
			return err
		}
		rep, err := built.File(context.Background(), p)
		fmt.Println(p)
		if rep == nil {
			fmt.Println("  not read:", err)
			failed++
			continue
		}
		for _, l := range rep.Lines() {
			fmt.Println("  " + l)
		}
		if err != nil {
			fmt.Println("  not finished:", err)
		}
		if *mods {
			for _, m := range rep.Modules {
				fmt.Printf("    %s %s\n", m.Path, m.Version)
			}
		}
	}
	fmt.Fprintln(os.Stderr, "This says which build-time protections a file has. It does not say whether the program can be exploited.")
	if failed == fs.NArg() {
		return fmt.Errorf("no file could be read as a program")
	}
	return nil
}
