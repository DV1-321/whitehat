package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/safefile"
)

// On Linux and macOS whitehat does its work for a person, whose environment
// folder it is, while part of it runs as root: the jobs that start with the
// computer, and what is started with sudo. This is who that person is.

type account struct {
	Name string
	Home string
}

// forWhom is the person a command with root's rights is for: the account that
// asked, named by whitehat's own page, or the one sudo or the password window
// of the desktop was started from; root itself when nobody else is there, as
// on a server that root looks after. Without root's rights it is the account
// it runs as. A test puts its own here.
var forWhom = func(asker string) (account, error) {
	if !elevated() {
		u, err := user.Current()
		if err != nil {
			return account{}, err
		}
		return account{u.Username, u.HomeDir}, nil
	}
	for _, name := range []string{asker, os.Getenv("SUDO_USER"), os.Getenv("PKEXEC_UID")} {
		if name != "" {
			return lookup(name)
		}
	}
	return lookup("0")
}

// lookup finds an account by its name or its number.
func lookup(name string) (account, error) {
	u, err := user.Lookup(name)
	if err != nil {
		if u, err = user.LookupId(name); err != nil {
			// An account of a company's directory is in no file of this
			// computer; the system's own tool knows it.
			if a, ok := getent(name); ok {
				return a, nil
			}
			return account{}, fmt.Errorf("there is no account %q on this computer", name)
		}
	}
	if !filepath.IsAbs(u.HomeDir) {
		return account{}, fmt.Errorf("the account %s has no home folder", u.Username)
	}
	return account{u.Username, u.HomeDir}, nil
}

func getent(name string) (account, bool) {
	if strings.HasPrefix(name, "-") {
		return account{}, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/getent", "passwd", name).Output()
	f := strings.Split(strings.TrimSpace(string(out)), ":")
	if err != nil || len(f) < 7 || !filepath.IsAbs(f[5]) {
		return account{}, false
	}
	return account{f[0], f[5]}, true
}

// dataOf is the folder with downloaded threat data a command goes by: the one
// that was named, or the person's own. With root's rights that is the folder
// of the person the environment folder env belongs to, not root's: the jobs
// of that person are what fills it.
func dataOf(data, env string) string {
	if thisOS == "windows" || !elevated() || data != defaultData() || os.Getenv("WHITEHAT_DATA") != "" {
		return data
	}
	uid, ok := safefile.Owner(env)
	if !ok || uid == 0 {
		return data
	}
	a, err := lookup(fmt.Sprint(uid))
	if err != nil {
		return data
	}
	return filepath.Join(a.Home, cacheIn(thisOS), "whitehat")
}

// cacheIn is where in a home folder programs keep what they can fetch again.
func cacheIn(goos string) string {
	if goos == "darwin" {
		return filepath.Join("Library", "Caches")
	}
	return ".cache"
}

// withSudo starts this program again with root's rights, in this terminal:
// sudo asks for the password. A test puts its own here.
var withSudo = func(exe string, args []string) error {
	sudo := ""
	for _, p := range []string{"/usr/bin/sudo", "/bin/sudo", "/usr/local/bin/sudo", "/run/wrappers/bin/sudo"} {
		if _, err := os.Stat(p); err == nil {
			sudo = p
			break
		}
	}
	if sudo == "" {
		return errors.New("this needs root's rights, and there is no sudo here. Become root (su -) and run: " + exe + " " + strings.Join(args, " "))
	}
	cmd := exec.Command(sudo, append([]string{"--", exe}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("what was started with root's rights did not go through (%v); what is above says why", err)
	}
	return nil
}
