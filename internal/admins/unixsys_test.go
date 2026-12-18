package admins

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Linux and macOS, driven through fakes on every system: nothing is read
// from this computer and nothing is run.

const (
	etcGroup = `root:x:0:
# a comment
sudo:x:27:alice,bob
wheel:x:10:root,alice
admin:x:115:
users:x:100:alice,bob,carol
carol:x:1003:
+nisgroup::::
a line that is not one
`
	etcPasswd = `root:x:0:0:root:/root:/bin/bash
toor:x:0:0:root again:/root:/bin/sh
alice:x:1000:1000:Alice:/home/alice:/bin/bash
bob:x:1001:1001::/home/bob:/bin/bash
carol:x:1002:27::/home/carol:/bin/bash
+::::::
`
)

func TestLinuxMembers(t *testing.T) {
	es := linuxMembers(etcGroup, etcPasswd)
	var got []string
	for _, e := range es {
		got = append(got, fmt.Sprintf("%s/%s builtin=%v primary=%v", e.Group, e.Name, e.Builtin, e.primary))
		if !e.Enabled || !e.Local || e.id != "" {
			t.Errorf("%+v", e)
		}
	}
	want := []string{
		"sudo/alice builtin=false primary=false",
		"sudo/bob builtin=false primary=false",
		"sudo/carol builtin=false primary=true",
		"wheel/root builtin=true primary=false",
		"wheel/alice builtin=false primary=false",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("members:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// uid 0 under another name is root too; listed and primary are one entry.
	es = linuxMembers("sudo:x:27:toor,carol\r\n", etcPasswd)
	if len(es) != 2 || !es[0].Builtin || es[1].Name != "carol" || !es[1].primary {
		t.Fatalf("%+v", es)
	}
	if es := linuxMembers("", ""); len(es) != 0 {
		t.Fatalf("empty files: %+v", es)
	}
}

// fakeLinux is /etc/group and /etc/passwd in memory, and a gpasswd that
// changes them.
type fakeLinux struct {
	files    map[string]string
	calls    []string
	root     bool
	bin      string
	binErr   error
	runFail  bool
	noEffect bool // gpasswd says nothing wrong but changes nothing
}

func newFakeLinux(group string) *fakeLinux {
	return &fakeLinux{files: map[string]string{groupFile: group, passwdFile: etcPasswd}, root: true, bin: "/usr/bin/gpasswd"}
}

func (f *fakeLinux) sys() linuxSys {
	return linuxSys{
		read: func(p string) ([]byte, error) {
			s, ok := f.files[p]
			if !ok {
				return nil, errors.New("no such file")
			}
			return []byte(s), nil
		},
		run:     f.run,
		root:    func() bool { return f.root },
		gpasswd: func() (string, error) { return f.bin, f.binErr },
	}
}

func (f *fakeLinux) run(_ context.Context, argv ...string) (string, error) {
	f.calls = append(f.calls, strings.Join(argv, " "))
	if f.runFail {
		return "", errors.New("gpasswd did not work")
	}
	if f.noEffect || len(argv) != 4 {
		return "", nil
	}
	flag, name, group := argv[1], argv[2], argv[3]
	var lines []string
	for _, line := range strings.Split(f.files[groupFile], "\n") {
		p := strings.Split(line, ":")
		if len(p) == 4 && p[0] == group {
			var ms []string
			for _, m := range strings.Split(p[3], ",") {
				if m != "" && m != name {
					ms = append(ms, m)
				}
			}
			if flag == "-a" {
				ms = append(ms, name)
			}
			p[3] = strings.Join(ms, ",")
			line = strings.Join(p, ":")
		}
		lines = append(lines, line)
	}
	f.files[groupFile] = strings.Join(lines, "\n")
	return "", nil
}

func TestLinuxRemove(t *testing.T) {
	f := newFakeLinux(etcGroup)
	if err := remove(ctx, f.sys(), "sudo", "bob"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.calls, "/usr/bin/gpasswd -d bob sudo")
	if strings.Contains(f.files[groupFile], "sudo:x:27:alice,bob") {
		t.Fatal("the fake did not change the group")
	}

	// alice stays an administrator through sudo when she leaves wheel.
	f = newFakeLinux("sudo:x:27:alice\nwheel:x:10:alice\n")
	f.files[passwdFile] = "alice:x:1000:1000::/home/alice:/bin/bash\n"
	if err := remove(ctx, f.sys(), "wheel", "alice"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.calls, "/usr/bin/gpasswd -d alice wheel")

	// The last one that counts stays; root does not count.
	f = newFakeLinux("sudo:x:27:alice\nwheel:x:10:root\n")
	f.files[passwdFile] = "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/bash\n"
	if err := remove(ctx, f.sys(), "sudo", "alice"); err == nil || !strings.Contains(err.Error(), "last administrator") {
		t.Fatalf("last administrator: %v", err)
	}
	wantCalls(t, f.calls)

	// A member by its primary group cannot be taken out with gpasswd.
	f = newFakeLinux(etcGroup)
	if err := remove(ctx, f.sys(), "sudo", "carol"); err == nil || !strings.Contains(err.Error(), "primary group") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("primary group: %v", err)
	}
	wantCalls(t, f.calls)

	// Names are exact: "Bob" is not bob.
	f = newFakeLinux(etcGroup)
	if err := remove(ctx, f.sys(), "sudo", "Bob"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.calls)

	// Not root, gpasswd missing or not root's alone: nothing runs.
	for name, change := range map[string]func(*fakeLinux){
		"not root": func(f *fakeLinux) { f.root = false },
		"missing":  func(f *fakeLinux) { f.bin = "" },
		"untrusted": func(f *fakeLinux) {
			f.bin, f.binErr = "", errors.New("/usr/bin/gpasswd could be changed by others than root")
		},
	} {
		f = newFakeLinux(etcGroup)
		change(f)
		if err := remove(ctx, f.sys(), "sudo", "bob"); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("%s: %v", name, err)
		}
		wantCalls(t, f.calls)
	}

	// gpasswd fails, or says nothing wrong and changes nothing.
	f = newFakeLinux(etcGroup)
	f.runFail = true
	if err := remove(ctx, f.sys(), "sudo", "bob"); err == nil || !strings.Contains(err.Error(), "could not take bob out of sudo") {
		t.Fatalf("failing gpasswd: %v", err)
	}
	f = newFakeLinux(etcGroup)
	f.noEffect = true
	if err := remove(ctx, f.sys(), "sudo", "bob"); err == nil || !strings.Contains(err.Error(), "still in") {
		t.Fatalf("gpasswd without effect: %v", err)
	}

	// /etc/group cannot be read.
	f = newFakeLinux(etcGroup)
	delete(f.files, groupFile)
	if err := remove(ctx, f.sys(), "sudo", "bob"); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("unread group file: %v", err)
	}
	wantCalls(t, f.calls)

	// Next to the command, only an account name and an administrators group.
	f = newFakeLinux(etcGroup)
	for _, c := range []struct{ group, name string }{{"users", "bob"}, {"sudo", "-x"}, {"sudo", "a b"}, {"root", "bob"}} {
		if err := f.sys().change(ctx, "-d", c.group, c.name); err == nil {
			t.Errorf("change %q %q passed", c.group, c.name)
		}
	}
	if err := f.sys().change(ctx, "-r", "sudo", "bob"); err == nil {
		t.Error("another flag passed")
	}
	wantCalls(t, f.calls)
}

func TestLinuxAdd(t *testing.T) {
	f := newFakeLinux(etcGroup)
	if err := add(ctx, f.sys(), "sudo", "dave"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.calls, "/usr/bin/gpasswd -a dave sudo")

	// There already, listed or by the primary group.
	for _, name := range []string{"alice", "carol"} {
		f = newFakeLinux(etcGroup)
		if err := add(ctx, f.sys(), "sudo", name); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, f.calls)
	}

	f = newFakeLinux(etcGroup)
	f.noEffect = true
	if err := add(ctx, f.sys(), "admin", "dave"); err == nil || !strings.Contains(err.Error(), "is not in") {
		t.Fatalf("gpasswd without effect: %v", err)
	}
	f = newFakeLinux(etcGroup)
	f.root = false
	if err := add(ctx, f.sys(), "sudo", "dave"); !errors.Is(err, errNotRoot) {
		t.Fatalf("not root: %v", err)
	}
	wantCalls(t, f.calls)
}

// ---- macOS ----

func TestParseDscl(t *testing.T) {
	for _, c := range []struct {
		out  string
		want string
		ok   bool
	}{
		{"GroupMembership: root alice\n", "[root alice]", true},
		{"GroupMembership:\n root alice bob\n", "[root alice bob]", true},
		{"GroupMembership: root\n alice\nRecordName: admin\n", "[root alice]", true},
		{"GroupMembership: root\r\n", "[root]", true},
		{"No such key: GroupMembership\n", "[]", true},
		{"", "[]", false},
		{"Group not found", "[]", false},
	} {
		names, ok := parseDscl(c.out)
		if fmt.Sprint(names) != c.want || ok != c.ok {
			t.Errorf("parseDscl(%q) = %v %v; want %s %v", c.out, names, ok, c.want, c.ok)
		}
	}
}

const (
	cmdDscl = dsclPath + " . -read /Groups/admin GroupMembership"
	cmdDel  = dseditgroupPath + " -o edit -d alice -t user admin"
	cmdAdd  = dseditgroupPath + " -o edit -a dave -t user admin"
)

// fakeMac answers dscl from recorded output, in order; the last repeats.
type fakeMac struct {
	calls     []string
	dscl      []string
	root      bool
	untrusted string // a path trusted refuses
	fail      map[string]bool
}

func (f *fakeMac) sys() macSys {
	return macSys{
		run:  f.run,
		root: func() bool { return f.root },
		trusted: func(p string) error {
			if p == f.untrusted {
				return errors.New(p + " could be changed by others than root")
			}
			return nil
		},
	}
}

func (f *fakeMac) run(_ context.Context, argv ...string) (string, error) {
	key := strings.Join(argv, " ")
	f.calls = append(f.calls, key)
	if f.fail[key] {
		return "", errors.New(key + " did not work: No such key: GroupMembership")
	}
	if key != cmdDscl || len(f.dscl) == 0 {
		return "", nil
	}
	out := f.dscl[0]
	if len(f.dscl) > 1 {
		f.dscl = f.dscl[1:]
	}
	return out, nil
}

func TestMac(t *testing.T) {
	f := &fakeMac{root: true, dscl: []string{"GroupMembership: root alice bob\n", "GroupMembership: root alice bob\n", "GroupMembership: root bob\n"}}
	es, err := f.sys().members(ctx)
	if err != nil || len(es) != 3 || !es[0].Builtin || es[1].Name != "alice" || es[1].Group != "admin" || !es[1].Enabled || !es[1].Local {
		t.Fatalf("members: %+v %v", es, err)
	}
	f.calls = nil
	if err := remove(ctx, f.sys(), "admin", "alice"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.calls, cmdDscl, cmdDel, cmdDscl)

	// root and alice alone: alice stays.
	f = &fakeMac{root: true, dscl: []string{"GroupMembership: root alice\n"}}
	if err := remove(ctx, f.sys(), "admin", "alice"); err == nil || !strings.Contains(err.Error(), "last administrator") {
		t.Fatalf("last administrator: %v", err)
	}
	wantCalls(t, f.calls, cmdDscl)

	f = &fakeMac{root: true, dscl: []string{"GroupMembership: root alice\n", "GroupMembership: root alice dave\n"}}
	if err := add(ctx, f.sys(), "admin", "dave"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.calls, cmdDscl, cmdAdd, cmdDscl)

	// Not root, or dseditgroup not root's alone: nothing runs.
	f = &fakeMac{root: false, dscl: []string{"GroupMembership: root alice bob\n"}}
	if err := remove(ctx, f.sys(), "admin", "alice"); !errors.Is(err, errNotRoot) {
		t.Fatalf("not root: %v", err)
	}
	f = &fakeMac{root: true, untrusted: dseditgroupPath, dscl: []string{"GroupMembership: root alice bob\n"}}
	if err := remove(ctx, f.sys(), "admin", "alice"); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("untrusted dseditgroup: %v", err)
	}
	wantCalls(t, f.calls)
	f = &fakeMac{root: true, untrusted: dsclPath}
	if _, err := f.sys().members(ctx); err == nil {
		t.Fatal("an untrusted dscl was run")
	}
	wantCalls(t, f.calls)

	// A group without the key has no members; an answer that is not one is an error.
	f = &fakeMac{root: true, fail: map[string]bool{cmdDscl: true}}
	if es, err := f.sys().members(ctx); err != nil || len(es) != 0 {
		t.Fatalf("no key: %+v %v", es, err)
	}
	f = &fakeMac{root: true, dscl: []string{"something else\n"}}
	if _, err := f.sys().members(ctx); err == nil {
		t.Fatal("an unreadable answer passed")
	}

	// Next to the command, only an account name and the admin group.
	f = &fakeMac{root: true}
	for _, c := range []struct{ group, name string }{{"staff", "alice"}, {"admin", "-x"}, {"wheel", "alice"}} {
		if err := f.sys().change(ctx, "-d", c.group, c.name); err == nil {
			t.Errorf("change %q %q passed", c.group, c.name)
		}
	}
	wantCalls(t, f.calls)
}
