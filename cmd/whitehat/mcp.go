package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"whitehat/internal/charter"
	"whitehat/internal/mcp"
)

// cmdMCP answers an AI client over this process's own input and output. The
// client starts it; nothing listens on the network. See internal/mcp for what
// it can be asked, which is all reading.
func cmdMCP(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data (env WHITEHAT_DATA)")
	list := fs.Bool("list", false, "print every tool a client can call and exit")
	parse(fs, args)
	if *list {
		fmt.Println("Every tool reads. None changes a file, a host or a rule.")
		fmt.Println()
		for _, t := range mcp.Tools {
			fmt.Printf("%s: %s\n", t.Name, t.Text)
			for name, text := range t.Args {
				fmt.Printf("  %s: %s\n", name, text)
			}
			fmt.Println()
		}
		return nil
	}
	if *env == "" {
		return fmt.Errorf("mcp needs -env <folder with CHARTER.md>")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	c, err := charter.Load(filepath.Join(dir, "CHARTER.md"))
	if err != nil {
		return err
	}
	// Standard output carries the protocol, so everything said to a person
	// goes to standard error.
	if c.Rules.MCP != "read" {
		fmt.Fprintln(os.Stderr, "whitehat mcp: the charter does not allow it, so every call will be refused. To let an AI client read this environment, add the row \"| mcp | read |\" to the Rules table in CHARTER.md. What it reads goes to wherever that client's model runs.")
	} else {
		fmt.Fprintf(os.Stderr, "whitehat mcp: answering for %s. Read-only. Each call is noted here.\n", dir)
	}
	return (&mcp.Server{Env: dir, Data: *data, Version: Version, Log: os.Stderr}).Serve(ctx, os.Stdin, os.Stdout)
}
