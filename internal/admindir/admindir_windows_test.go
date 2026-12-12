package admindir

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"whitehat/internal/winps"
)

// elevated is collect.Elevated, which this package's tests cannot import:
// collect uses decoy, and decoy uses this package.
func elevated() bool {
	f, err := os.Open(`\\.\PHYSICALDRIVE0`)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// Windows' own program and its folder are ones only administrators can
// change; a file this test makes, as the account it runs as, is one that
// account can change, unless the test runs with administrator rights.
func TestProblemOnThisComputer(t *testing.T) {
	cmd := filepath.Join(winps.System32(), "cmd.exe")
	if why := Problem(cmd); why != "" {
		t.Errorf("%s: %s", cmd, why)
	}
	if why := Problem(winps.System32()); why != "" {
		t.Errorf("%s: %s", winps.System32(), why)
	}
	mine := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(mine, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if why := Problem(mine); why == "" && !elevated() {
		t.Errorf("%s, made by the account, is said to be safe", mine)
	}
	if why := Problem(filepath.Join(t.TempDir(), "absent")); why == "" {
		t.Error("a missing file is said to be safe")
	}
}

// With administrator rights: Ensure makes a folder that only they can
// change, takes over one that others could, and refuses a link.
func TestEnsure(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "whitehat")
	if !elevated() {
		if err := Ensure(dir); err == nil {
			t.Error("a folder owned by Administrators was made without administrator rights")
		}
		t.Skip("the rest needs administrator rights")
	}
	if err := Ensure(dir); err != nil {
		t.Fatal(err)
	}
	if why := Problem(dir); why != "" {
		t.Fatalf("made: %s", why)
	}
	// A file made in it by an administrator is one only they can change.
	f := filepath.Join(dir, "list.json")
	if err := os.WriteFile(f, []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	if why := Problem(f); why != "" {
		t.Errorf("a file in it: %s", why)
	}
	if err := Ensure(dir); err != nil {
		t.Errorf("again: %v", err)
	}

	// A folder that Users may change is taken over.
	open := filepath.Join(base, "open")
	sd, err := fromSDDL("D:(A;OICI;FA;;;BU)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")
	if err != nil {
		t.Fatal(err)
	}
	sa := syscall.SecurityAttributes{SecurityDescriptor: uintptr(sd)}
	sa.Length = uint32(unsafe.Sizeof(sa))
	p, _ := syscall.UTF16PtrFromString(open)
	err = syscall.CreateDirectory(p, &sa)
	syscall.LocalFree(syscall.Handle(uintptr(sd)))
	if err != nil {
		t.Fatal(err)
	}
	if why := Problem(open); !strings.Contains(why, "Users may change it") {
		t.Fatalf("an open folder: %q", why)
	}
	if err := Ensure(open); err != nil {
		t.Fatal(err)
	}
	if why := Problem(open); why != "" {
		t.Errorf("taken over: %s", why)
	}

	// A link at that name is refused, and what it points to is not changed.
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	before, _ := one(target)
	link := filepath.Join(base, "link")
	if out, err := exec.Command(filepath.Join(winps.System32(), "cmd.exe"), "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := Ensure(link); err == nil {
		t.Error("a link was taken over")
	}
	if after, _ := one(target); after != before {
		t.Errorf("what the link points to changed: %q, was %q", after, before)
	}
}
