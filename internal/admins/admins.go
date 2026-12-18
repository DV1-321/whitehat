// Package admins reads who is in this computer's administrators group, and
// takes one account out of it or puts it back.
//
// What keeps it narrow:
//   - it acts only on the computer it runs on, with the rights it was
//     started with: administrator rights on Windows, root on Linux and macOS;
//   - it acts only on the administrators group of the system ("administrators"
//     on Windows, the group with the SID S-1-5-32-544 whatever its local
//     name; "sudo", "wheel" or "admin" on Linux; "admin" on macOS), and only
//     on account names NameRe lets through. Both are checked before anything
//     runs, and again next to each command;
//   - on Windows the commands are constants, and the account reaches them
//     through an environment variable, checked again inside the script. On
//     Linux and macOS the programs are run from fixed paths, after checking
//     that only root can change them, with a fixed list of arguments, never
//     through a shell;
//   - it refuses to take out the last administrator account (apart from the
//     built-in one, Administrator or root), so that nobody is left able to
//     administer the computer, and refuses when two accounts in the group
//     have the name asked for;
//   - after a change, the group is read again, and only what it then shows
//     counts.
//
// What it does not do:
//   - it does not see administrator rights given any other way: sudoers
//     lines for single users, Linux groups kept outside /etc/group (LDAP,
//     SSSD), nested groups on macOS, or Windows groups whose members come
//     from a domain;
//   - Enabled is known only on Windows, and only for accounts of this
//     computer: a locked Linux or macOS account counts as enabled;
//   - it does nothing on systems other than Windows, Linux and macOS
//     (ErrManual).
//
// Untried on a real computer, apart from reading the group on Windows: the
// commands that change the group are tested only against recorded answers.
package admins

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// NameRe is the account names whitehat will act on:
// ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$
var NameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// GroupRe, the group names whitehat acts on, is each system's own: see
// admins_windows.go, admins_linux.go, admins_darwin.go and admins_other.go.

// Member is one account in an administrators group now.
type Member struct {
	Name    string // the account name alone, without computer or domain
	Group   string // as GroupRe: "administrators", "sudo", "wheel" or "admin"
	Enabled bool   // false only where the system says the account is disabled (Windows); true elsewhere
	Builtin bool   // Windows' built-in Administrator (RID 500), or root (uid 0)
	Local   bool   // a local account of this computer (on Windows: PrincipalSource Local or MicrosoftAccount); false for domain/Entra accounts and groups
}

// ErrManual is returned on systems where this is not built.
var ErrManual = errors.New("whitehat cannot change who is an administrator on this system yet, so nothing was changed. Do it in the system's own user settings, as an administrator")

// Members lists the members of every administrators group of this system now.
func Members(ctx context.Context) ([]Member, error) {
	s := local()
	if s == nil {
		return nil, ErrManual
	}
	es, err := s.members(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Member, len(es))
	for i, e := range es {
		out[i] = e.Member
	}
	return out, nil
}

// Remove takes the account out of the group. It validates name with NameRe
// and group with GroupRe first, and runs nothing otherwise. An account that
// is not in the group is no error.
func Remove(ctx context.Context, group, name string) error {
	s := local()
	if s == nil {
		return ErrManual
	}
	if err := check(GroupRe, group, name); err != nil {
		return err
	}
	return remove(ctx, s, group, name)
}

// Add puts the account back in the group, validated as Remove. An account
// that is in the group already is no error.
func Add(ctx context.Context, group, name string) error {
	s := local()
	if s == nil {
		return ErrManual
	}
	if err := check(GroupRe, group, name); err != nil {
		return err
	}
	return add(ctx, s, group, name)
}

// entry is a Member with what the system needs to act on it.
type entry struct {
	Member
	id      string // Windows: the account's SID; "" elsewhere
	primary bool   // Linux: the group is the account's primary group (in /etc/passwd), so it is a member without being listed
}

// system is what the package needs from the operating system. Tests give
// one that answers from recorded output.
type system interface {
	// members reads; it changes nothing.
	members(ctx context.Context) ([]entry, error)
	// ready says why nothing can be changed here now (not root, a program
	// missing), or nil. It runs nothing.
	ready() error
	// remove takes e out of group; add puts the account name in it. Each
	// checks its values again, next to its command.
	remove(ctx context.Context, group string, e entry) error
	add(ctx context.Context, group, name string) error
	// same says two account names name the same account.
	same(a, b string) bool
}

// check lets through only an account name of NameRe and a group of groups.
func check(groups *regexp.Regexp, group, name string) error {
	if !NameRe.MatchString(name) {
		return fmt.Errorf("%q is not an account name whitehat acts on (up to 64 letters, digits, '.', '_' and '-', starting with a letter or digit); nothing was changed", name)
	}
	if !groups.MatchString(group) {
		return fmt.Errorf("%q is not an administrators group whitehat acts on here; nothing was changed", group)
	}
	return nil
}

// find is the entries of group with that name.
func find(es []entry, group, name string, same func(a, b string) bool) []entry {
	var out []entry
	for _, e := range es {
		if e.Group == group && same(e.Name, name) {
			out = append(out, e)
		}
	}
	return out
}

// counts says e is an account that can administer this computer and is not
// the built-in one: enabled as far as the system says, and, on Windows,
// known by a name rather than only by a SID that nothing resolves.
func counts(e entry) bool {
	return e.Enabled && !e.Builtin && !(e.id != "" && e.Name == e.id)
}

// lastAdmin refuses to take out target when no other membership that counts
// would be left. The same account in another administrators group counts:
// it stays an administrator through that one.
func lastAdmin(es []entry, target entry) error {
	for _, e := range es {
		if e.Group == target.Group && e.Name == target.Name && e.id == target.id {
			continue
		}
		if counts(e) {
			return nil
		}
	}
	return fmt.Errorf("%s is the last administrator account of this computer (apart from the built-in one), so taking it out of %s could leave nobody able to administer this computer; nothing was changed. Make another account an administrator first", target.Name, target.Group)
}

func names(es []entry) string {
	var out []string
	for _, e := range es {
		what := "an account of this computer"
		if !e.Local {
			what = "not an account of this computer"
		}
		out = append(out, fmt.Sprintf("%s (%s)", e.Name, what))
	}
	return strings.Join(out, ", ")
}

// remove takes name out of group: the group is read, the account found and
// the refusals made, the command run, and the group read again.
func remove(ctx context.Context, s system, group, name string) error {
	if err := s.ready(); err != nil {
		return err
	}
	before, err := s.members(ctx)
	if err != nil {
		return fmt.Errorf("could not read who is an administrator: %w; nothing was changed", err)
	}
	hits := find(before, group, name, s.same)
	switch {
	case len(hits) == 0:
		return nil
	case len(hits) > 1:
		return fmt.Errorf("%d accounts named %s are in %s: %s. whitehat cannot tell which one is meant, so nothing was changed; take it out by hand", len(hits), name, group, names(hits))
	}
	if err := lastAdmin(before, hits[0]); err != nil {
		return err
	}
	if err := s.remove(ctx, group, hits[0]); err != nil {
		return fmt.Errorf("could not take %s out of %s: %w", name, group, err)
	}
	after, err := s.members(ctx)
	if err != nil {
		return fmt.Errorf("the command reported no error, but who is an administrator could not be read back: %w", err)
	}
	if len(find(after, group, name, s.same)) > 0 {
		return fmt.Errorf("the command reported no error, but %s is still in %s", name, group)
	}
	return nil
}

// add puts name in group, and reads the group again.
func add(ctx context.Context, s system, group, name string) error {
	if err := s.ready(); err != nil {
		return err
	}
	before, err := s.members(ctx)
	if err != nil {
		return fmt.Errorf("could not read who is an administrator: %w; nothing was changed", err)
	}
	if len(find(before, group, name, s.same)) > 0 {
		return nil
	}
	if err := s.add(ctx, group, name); err != nil {
		return fmt.Errorf("could not put %s in %s: %w", name, group, err)
	}
	after, err := s.members(ctx)
	if err != nil {
		return fmt.Errorf("the command reported no error, but who is an administrator could not be read back: %w", err)
	}
	if len(find(after, group, name, s.same)) == 0 {
		return fmt.Errorf("the command reported no error, but %s is not in %s", name, group)
	}
	return nil
}
