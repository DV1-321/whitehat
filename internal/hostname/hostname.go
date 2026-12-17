// Package hostname says what this computer is called, so that whitehat knows
// its own row in a charter and its own inventory again.
//
// On Windows that is one steady word. On a Mac it is not: the name the system
// reports ends in a domain the network gives it ("pats-mac.local" at home,
// "pats-mac.lan" somewhere else), and some networks give it another name
// altogether. The name its owner sees under Sharing stays the same, so that
// one comes first there. A name can also be longer than a charter allows, or
// have letters a charter does not take.
package hostname

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// max is how long a host's name in a charter may be.
const max = 63

var (
	fits = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`) // as the charter takes it
	odd  = regexp.MustCompile(`[^a-z0-9._-]+`)
)

// system is what the system calls this computer, the steadiest name first. It
// is asked once: a computer that is given another name while whitehat runs is
// still the one its charter names. A test puts its own here.
var system = sync.OnceValue(func() []string {
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(steady())
	name, _ := os.Hostname()
	add(name)
	if len(out) > 1 { // what a computer without a name says of itself
		out = slices.DeleteFunc(out, func(s string) bool { return s == "localhost" })
	}
	return out
})

// Own is this computer's name as whitehat writes it in a charter and on an
// inventory, or "" when nothing of it could stand there.
func Own() string {
	names := system()
	for _, n := range names {
		if fits.MatchString(n) {
			return n
		}
		if s := short(n); fits.MatchString(s) {
			return s
		}
	}
	for _, n := range names {
		if s := clean(n); s != "" {
			return s
		}
	}
	return ""
}

// Names are the names the system gives this computer, in lower case, the
// steadiest first.
func Names() []string { return slices.Clone(system()) }

// Exactly reports whether name is one of them.
func Exactly(name string) bool {
	return slices.Contains(system(), strings.ToLower(strings.TrimSpace(name)))
}

// Is reports whether name can be this computer's: one of its names, with or
// without the domain, or what Own makes of it. Two names that each have a
// domain of their own, and not the same one, are two computers.
func Is(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || name == "localhost" {
		return false
	}
	for _, n := range system() {
		if n == name || clean(n) == name ||
			short(n) == short(name) && (!strings.Contains(n, ".") || !strings.Contains(name, ".")) {
			return true
		}
	}
	return false
}

func short(name string) string {
	s, _, _ := strings.Cut(name, ".")
	return s
}

// clean makes a name one a charter takes: "büro pc" is b-ro-pc there.
func clean(name string) string {
	s := strings.Trim(odd.ReplaceAllString(short(name), "-"), "._-")
	if len(s) > max {
		s = strings.TrimRight(s[:max], "._-")
	}
	return s
}
