//go:build !windows && go1.25

package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// person is the account, not root, whose folder these tests use.
const person = 12345

// theirs is a folder of that person, for tests that run as root.
func theirs(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := filepath.Join(t.TempDir(), "env")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, person, person); err != nil {
		t.Fatal(err)
	}
	return dir
}

func belongs(t *testing.T, path string, uid int) {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil {
		t.Error(err)
		return
	}
	if got, _, _ := ownerOf(st); got != uid {
		t.Errorf("%s belongs to %d, not %d", path, got, uid)
	}
}

func TestRootGivesWhatItMakes(t *testing.T) {
	env := theirs(t)
	if err := MkdirAll(filepath.Join(env, "agent", "evidence"), 0o750); err != nil {
		t.Fatal(err)
	}
	note := filepath.Join(env, "agent", "note.json")
	for _, text := range []string{"one", "two"} {
		if err := Write(note, []byte(text), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := Read(note, 100); err != nil || string(b) != "two" {
		t.Errorf("%q, %v", b, err)
	}
	log := filepath.Join(env, "log.jsonl")
	for range 2 {
		f, err := Append(log, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("line\n")
		f.Close()
	}
	if b, _ := os.ReadFile(log); string(b) != "line\nline\n" {
		t.Errorf("%q", b)
	}
	lock := filepath.Join(env, "lock")
	f, err := Create(lock, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := Create(lock, 0o640); !errors.Is(err, os.ErrExist) {
		t.Errorf("a second lock: %v", err)
	}
	for _, p := range []string{"agent", "agent/evidence", "agent/note.json", "log.jsonl", "lock"} {
		belongs(t, filepath.Join(env, p), person)
	}
	if st, _ := os.Stat(note); st.Mode().Perm() != 0o640 {
		t.Errorf("%v", st.Mode())
	}
	left, _ := filepath.Glob(filepath.Join(env, "agent", ".*.tmp"))
	if len(left) > 0 {
		t.Errorf("left: %v", left)
	}
	// What is there already keeps its owner, and root's own stays root's.
	own := filepath.Join(t.TempDir(), "own")
	if err := MkdirAll(own, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Write(filepath.Join(own, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	belongs(t, own, 0)
	belongs(t, filepath.Join(own, "x"), 0)
}

// A link on the way, or at the name itself, leads root nowhere unless root
// made it.
func TestRootFollowsNoOnesLink(t *testing.T) {
	env := theirs(t)
	system := t.TempDir() // stands for a folder of the system
	secret := filepath.Join(system, "shadow")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := func(name, to string, uid int) string {
		p := filepath.Join(env, name)
		if err := os.Symlink(to, p); err != nil {
			t.Fatal(err)
		}
		if err := os.Lchown(p, uid, uid); err != nil {
			t.Fatal(err)
		}
		return p
	}
	agent := link("agent", system, person)
	if err := Write(filepath.Join(agent, "x.json"), []byte("x"), 0o640); err == nil {
		t.Error("it wrote through the link")
	}
	if err := MkdirAll(filepath.Join(agent, "new"), 0o750); err == nil {
		t.Error("it made a folder through the link")
	}
	if _, err := Append(filepath.Join(agent, "x.log"), 0o640); err == nil {
		t.Error("it opened a log through the link")
	}
	if entries, _ := os.ReadDir(system); len(entries) != 1 {
		t.Errorf("there: %v", entries)
	}
	for _, p := range []string{filepath.Join(agent, "shadow"), link("CHARTER.md", secret, person)} {
		if b, err := Read(p, 100); err == nil {
			t.Errorf("it read %q for them", b)
		}
		if f, err := Append(p, 0o640); err == nil {
			f.Close()
			t.Errorf("it opened %s", p)
		}
	}
	// A second name of a file of the system is no better than a link.
	hard := filepath.Join(env, "alerts.jsonl")
	if err := os.Link(secret, hard); err != nil {
		t.Fatal(err)
	}
	if f, err := Append(hard, 0o640); err == nil {
		f.Close()
		t.Error("it opened a second name of a file of the system")
	}
	if _, err := Read(hard, 100); err == nil {
		t.Error("it read a second name of a file of the system")
	}
	if err := Write(hard, []byte("new"), 0o640); err != nil {
		t.Error(err)
	}
	if b, _ := os.ReadFile(secret); string(b) != "secret" {
		t.Errorf("the file of the system now holds %q", b)
	}
	belongs(t, secret, 0)
	// Root's own link is a way like any other (/tmp on a Mac is one).
	mine := link("mine", system, 0)
	if err := Write(filepath.Join(mine, "y"), []byte("y"), 0o640); err != nil {
		t.Error(err)
	}
	if b, _ := os.ReadFile(filepath.Join(system, "y")); string(b) != "y" {
		t.Errorf("%q", b)
	}
	// A link that leads round and round ends.
	link("round", filepath.Join(env, "round"), 0)
	if err := Write(filepath.Join(env, "round", "z"), nil, 0o640); err == nil {
		t.Error("it came out of a ring")
	}
}

// A missing file is said to be missing, and reading never makes one.
func TestReadMakesNothing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "none")
	if _, err := Read(p, 10); !os.IsNotExist(err) {
		t.Error(err)
	}
	if _, err := os.Lstat(p); err == nil {
		t.Error("it made the file")
	}
	if _, err := Read(filepath.Join(p, "deeper"), 10); !os.IsNotExist(err) {
		t.Error(err)
	}
}

func TestSwap(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := Write(p, []byte("one"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := Swap(p, []byte("two"), 0o640, func() bool { return false }); !errors.Is(err, ErrChanged) {
		t.Error(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "one" {
		t.Errorf("%q", b)
	}
	if err := Swap(p, []byte("two"), 0o640, func() bool { return true }); err != nil {
		t.Error(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "two" {
		t.Errorf("%q", b)
	}
}
