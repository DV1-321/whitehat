package admins

// Linux and macOS. This file has no build tag on purpose: the parsers and
// the order of the commands are tested on every system, Windows too, with
// recorded files and command output. Only the part that really runs a
// program (run_unix.go) and picks the system (admins_linux.go,
// admins_darwin.go) is built for Linux and macOS alone.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// runFunc runs one program. argv[0] is the program's absolute path, fixed in
// this package; every other element is passed to it as one argument, as it
// is: no shell reads them. It returns what the program printed on its
// standard output, and an error in plain words, with what it printed on its
// standard error, when it did not run or did not succeed. The real one is
// execRun (run_unix.go); the tests give a recording fake.
type runFunc func(ctx context.Context, argv ...string) (string, error)

// errNotRoot is said before any program is started without root.
var errNotRoot = errors.New("changing who is an administrator needs root on this computer: run whitehat with sudo; nothing was changed")

// ---- Linux ----

// linuxGroups are the administrators groups of Linux distributions: sudo
// (Debian, Ubuntu), wheel (Fedora, Red Hat, Arch, SUSE) and admin (older
// Ubuntu).
var linuxGroups = []string{"sudo", "wheel", "admin"}

const (
	groupFile  = "/etc/group"
	passwdFile = "/etc/passwd"
)

type groupLine struct {
	name, gid string
	members   []string
}

type passwdLine struct {
	name, uid, gid string
}

// fileLines is the lines of /etc/group or /etc/passwd that hold an entry:
// not empty, not a comment, not an NIS "+" or "-" line.
func fileLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || line[0] == '#' || line[0] == '+' || line[0] == '-' {
			continue
		}
		out = append(out, line)
	}
	return out
}

// parseGroupFile reads /etc/group: name:password:gid:member,member. A line
// that does not have the four fields is passed over.
func parseGroupFile(text string) []groupLine {
	var out []groupLine
	for _, line := range fileLines(text) {
		f := strings.Split(line, ":")
		if len(f) != 4 || f[0] == "" {
			continue
		}
		g := groupLine{name: f[0], gid: f[2]}
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				g.members = append(g.members, m)
			}
		}
		out = append(out, g)
	}
	return out
}

// parsePasswdFile reads /etc/passwd: name:password:uid:gid:gecos:home:shell.
func parsePasswdFile(text string) []passwdLine {
	var out []passwdLine
	for _, line := range fileLines(text) {
		f := strings.Split(line, ":")
		if len(f) != 7 || f[0] == "" {
			continue
		}
		out = append(out, passwdLine{name: f[0], uid: f[2], gid: f[3]})
	}
	return out
}

// linuxMembers is the members of the administrators groups: those listed in
// /etc/group, and those whose primary group it is in /etc/passwd. Each
// account is there once per group, in the order of the files.
func linuxMembers(groupText, passwdText string) []entry {
	users := parsePasswdFile(passwdText)
	root := map[string]bool{"root": true}
	for _, u := range users {
		if u.uid == "0" {
			root[u.name] = true
		}
	}
	var out []entry
	for _, want := range linuxGroups {
		at := map[string]int{} // name → index in out, for this group
		put := func(name string, primary bool) {
			if i, ok := at[name]; ok {
				out[i].primary = out[i].primary || primary
				return
			}
			at[name] = len(out)
			out = append(out, entry{Member: Member{Name: name, Group: want, Enabled: true, Builtin: root[name], Local: true}, primary: primary})
		}
		gids := map[string]bool{}
		for _, g := range parseGroupFile(groupText) {
			if g.name != want {
				continue
			}
			gids[g.gid] = true
			for _, m := range g.members {
				put(m, false)
			}
		}
		for _, u := range users {
			if gids[u.gid] {
				put(u.name, true)
			}
		}
	}
	return out
}

type linuxSys struct {
	read    func(path string) ([]byte, error)
	run     runFunc
	root    func() bool
	gpasswd func() (string, error) // gpasswd's path, "" when it is not there
}

func (s linuxSys) members(context.Context) ([]entry, error) {
	g, err := s.read(groupFile)
	if err != nil {
		return nil, fmt.Errorf("could not read %s: %w", groupFile, err)
	}
	p, err := s.read(passwdFile)
	if err != nil {
		return nil, fmt.Errorf("could not read %s: %w", passwdFile, err)
	}
	return linuxMembers(string(g), string(p)), nil
}

func (s linuxSys) ready() error {
	if !s.root() {
		return errNotRoot
	}
	bin, err := s.gpasswd()
	if err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	if bin == "" {
		return errors.New("gpasswd was not found in /usr/bin or /usr/sbin, so whitehat cannot change the group here; nothing was changed. Install it (the package is usually called passwd or shadow-utils) or change the group by hand, as root")
	}
	return nil
}

// same: Linux account names are exact.
func (linuxSys) same(a, b string) bool { return a == b }

// change runs gpasswd with flag ("-d" takes out, "-a" puts in).
func (s linuxSys) change(ctx context.Context, flag, group, name string) error {
	if !slices.Contains(linuxGroups, group) || !NameRe.MatchString(name) || (flag != "-d" && flag != "-a") {
		return errors.New("refused: not an account name and an administrators group")
	}
	if !s.root() {
		return errNotRoot
	}
	bin, err := s.gpasswd()
	if err != nil || bin == "" {
		return fmt.Errorf("gpasswd cannot be run: %v", err)
	}
	_, err = s.run(ctx, bin, flag, name, group)
	return err
}

func (s linuxSys) remove(ctx context.Context, group string, e entry) error {
	if e.primary {
		return fmt.Errorf("%s is in %s because it is the account's primary group (in %s), which gpasswd cannot change; nothing was changed. As root, give %s another primary group first (usermod -g <group> %s)", e.Name, group, passwdFile, e.Name, e.Name)
	}
	return s.change(ctx, "-d", group, e.Name)
}

func (s linuxSys) add(ctx context.Context, group, name string) error {
	return s.change(ctx, "-a", group, name)
}

// ---- macOS ----

const (
	macGroup        = "admin"
	dsclPath        = "/usr/bin/dscl"
	dseditgroupPath = "/usr/sbin/dseditgroup"
)

// parseDscl reads what "dscl . -read /Groups/admin GroupMembership" prints:
// "GroupMembership: root alice", or, when the names are long, the key alone
// on its line and the names on the lines after it, each line starting with a
// space. ok is false when the answer is neither that nor dscl saying the
// group has no such key (no members).
func parseDscl(out string) (names []string, ok bool) {
	if strings.Contains(out, "No such key: GroupMembership") {
		return nil, true
	}
	lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
	for i, line := range lines {
		rest, found := strings.CutPrefix(line, "GroupMembership:")
		if !found {
			continue
		}
		names = append(names, strings.Fields(rest)...)
		for _, next := range lines[i+1:] {
			if next == "" || (next[0] != ' ' && next[0] != '\t') {
				break
			}
			names = append(names, strings.Fields(next)...)
		}
		return names, true
	}
	return nil, false
}

type macSys struct {
	run     runFunc
	root    func() bool
	trusted func(path string) error // why the program at path should not be run as root, or nil
}

func (s macSys) members(ctx context.Context) ([]entry, error) {
	if err := s.trusted(dsclPath); err != nil {
		return nil, err
	}
	out, err := s.run(ctx, dsclPath, ".", "-read", "/Groups/admin", "GroupMembership")
	if err != nil {
		if strings.Contains(err.Error(), "No such key: GroupMembership") {
			return nil, nil
		}
		return nil, err
	}
	names, ok := parseDscl(out)
	if !ok {
		return nil, fmt.Errorf("the answer of dscl could not be read: %q", out)
	}
	var es []entry
	seen := map[string]bool{}
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			es = append(es, entry{Member: Member{Name: n, Group: macGroup, Enabled: true, Builtin: n == "root", Local: true}})
		}
	}
	return es, nil
}

func (s macSys) ready() error {
	if !s.root() {
		return errNotRoot
	}
	if err := s.trusted(dseditgroupPath); err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	return nil
}

// same: macOS short names are exact.
func (macSys) same(a, b string) bool { return a == b }

// change runs dseditgroup with flag ("-d" takes out, "-a" puts in).
func (s macSys) change(ctx context.Context, flag, group, name string) error {
	if group != macGroup || !NameRe.MatchString(name) || (flag != "-d" && flag != "-a") {
		return errors.New("refused: not an account name and the admin group")
	}
	if err := s.ready(); err != nil {
		return err
	}
	_, err := s.run(ctx, dseditgroupPath, "-o", "edit", flag, name, "-t", "user", macGroup)
	return err
}

func (s macSys) remove(ctx context.Context, group string, e entry) error {
	return s.change(ctx, "-d", group, e.Name)
}

func (s macSys) add(ctx context.Context, group, name string) error {
	return s.change(ctx, "-a", group, name)
}
