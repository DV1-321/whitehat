package main

import (
	"flag"
	"fmt"
	"path/filepath"

	"whitehat/internal/auth"
)

// cmdSignin shows or removes the page's sign-in (see internal/auth). Setting
// one is done on the page, under Settings, where the browser is.
func cmdSignin(args []string) error {
	fs := flag.NewFlagSet("signin", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	reset := fs.Bool("reset", false, "remove the passphrase and the passkeys; the page then asks you to choose again")
	parse(fs, args)
	if *env == "" {
		return fmt.Errorf("signin needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	if *reset {
		if err := auth.Reset(dir); err != nil {
			return err
		}
		fmt.Println("The sign-in is removed. The page asks you to choose again the next time it opens.")
		return nil
	}
	st, err := auth.Load(dir)
	if err != nil {
		return err
	}
	switch {
	case st.Required():
		pass := "no passphrase"
		if st.HasPassphrase() {
			pass = "a passphrase"
		}
		fmt.Printf("The page asks for a sign-in: %s, %d passkeys.\n", pass, len(st.Passkeys))
	case st.Skipped:
		fmt.Println("The page opens without sign-in; you chose that. Change it under Settings on the page.")
	default:
		fmt.Println("Not chosen yet. The page asks the first time it opens.")
	}
	fmt.Println("Sign-in keeps other people at this keyboard out of the page. It does not lock the files in this folder.")
	return nil
}
