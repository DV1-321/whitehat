package main

import (
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// adminNeeded is what a command answers when all it lacks is administrator
// rights (root's on Linux and macOS). main then asks for them itself and
// starts the same command again with them, as "whitehat tasks -register"
// does, so nobody has to know what an elevated prompt is. args is that
// command; it is nil when nobody is there to approve.
type adminNeeded struct {
	why  string
	args []string
}

func (e *adminNeeded) Error() string {
	if thisOS == "windows" {
		return e.why + "; run this from a window opened as administrator"
	}
	return e.why + "; run this with sudo"
}

// unattended are the switches of a start no person is watching: the page's,
// a task's, a script's. Such a start is never begun again behind a prompt
// nobody would see.
var unattended = []string{"yes", "auto", "progress", "pause", "quiet"}

// needsAdmin is the answer of the command fs parsed when it lacks only
// administrator rights. why says what needs them, without what to do about
// it. whole gives, by flag, the folders by their whole paths: the new start
// is somewhere else and may be another account, so neither "." nor a default
// of the home folder would mean the same there.
func needsAdmin(why string, fs *flag.FlagSet, whole map[string]string) error {
	e := &adminNeeded{why: why}
	args, set, alone := strings.Fields(fs.Name()), map[string]bool{}, false
	fs.Visit(func(f *flag.Flag) {
		v := f.Value.String()
		if slices.Contains(unattended, f.Name) && v == "true" {
			alone = true
		}
		if w := whole[f.Name]; w != "" {
			v = w
		}
		set[f.Name] = true
		args = append(args, "-"+f.Name+"="+v)
	})
	if alone {
		return e
	}
	var more []string
	for name, v := range whole {
		if !set[name] && fs.Lookup(name) != nil && v != "" {
			more = append(more, "-"+name+"="+v)
		}
	}
	slices.Sort(more)
	args = append(args, more...)
	e.args = append(args, fs.Args()...)
	return e
}

// atTerminal reports whether a person's keyboard is what this program reads
// from: a console, not a file, a pipe, or the nothing a task or another
// program hands it. A test puts its own here.
var atTerminal = personTypes

// inWindow is the first argument of a start in a window of its own, which
// Windows opens for a program started with administrator rights: the window
// then stays until Enter, or what was done could not be read.
const inWindow = "-window"

// withAdmin gives a command that lacked only administrator rights a second
// start with them: Windows asks for approval and opens a window, sudo asks
// for the password in this terminal. Any other error, and one of a start
// nobody is watching, comes back as it is. A nil answer means the work went
// on, or goes on, there.
func withAdmin(err error) error {
	var need *adminNeeded
	if !errors.As(err, &need) || need.args == nil || elevated() || !atTerminal() {
		return err
	}
	args := need.args
	if thisOS == "windows" {
		args = append([]string{inWindow}, args...)
	}
	switch _, e := asAdmin(args); {
	case e == nil:
		return nil
	case thisOS == "windows":
		return fmt.Errorf("%s, and whitehat could not ask for them here (%v). Start it from a window opened as administrator", need.why, e)
	default:
		return e
	}
}

// wholePath is p from the root of its drive; p itself where that cannot be
// worked out, and "" stays "".
func wholePath(p string) string {
	if abs, err := filepath.Abs(p); err == nil && p != "" {
		return abs
	}
	return p
}

// leftWords says how many fixes "whitehat fix -all" left for a start with
// administrator rights.
func leftWords(n int) string {
	if n == 1 {
		return "1 more fix on this computer needs administrator rights"
	}
	return fmt.Sprintf("%d more fixes on this computer need administrator rights", n)
}
