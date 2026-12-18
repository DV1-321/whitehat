//go:build windows

package restoretest

// These tests work in folders of their own under the test's temporary
// folder, never in an account's real Contacts or on a backup disk, and
// need no administrator rights.

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/winps"
)

// tempHome is a made-up account folder with Contacts, by the path Windows
// gives for it (no short names).
func tempHome(t *testing.T) (root, home string) {
	root, err := finalOf(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	home = filepath.Join(root, "pat")
	if err := os.MkdirAll(filepath.Join(home, testFolder), 0o755); err != nil {
		t.Fatal(err)
	}
	return root, home
}

func homeTarget(home, store string) Target {
	return Target{Kind: FileHistory, Account: "pat", Folder: filepath.Join(home, testFolder), Home: home, Backup: store}
}

// junction makes a junction, which needs no administrator rights.
func junction(t *testing.T, link, to string) {
	t.Helper()
	out, err := exec.Command(filepath.Join(winps.System32(), "cmd.exe"), "/c", "mklink", "/J", link, to).CombinedOutput()
	if err != nil {
		t.Skipf("no junction could be made: %v %s", err, out)
	}
}

func TestPlantWindows(t *testing.T) {
	ctx := context.Background()
	root, home := tempHome(t)
	tg := homeTarget(home, "")
	want := filepath.Join(home, testFolder, FileName)
	p, err := local{}.Plant(ctx, tg, []byte("one"))
	if err != nil || p != want {
		t.Fatalf("%q %v", p, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "one" {
		t.Errorf("content %q", b)
	}
	// A read-only file of that name is replaced.
	if err := os.Chmod(p, 0o444); err != nil {
		t.Fatal(err)
	}
	if _, err := (local{}).Plant(ctx, tg, []byte("two")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "two" {
		t.Errorf("content %q", b)
	}
	// A second name of another file: the name goes, the file stays as it was.
	other := filepath.Join(root, "system file.txt")
	os.WriteFile(other, []byte("keep me"), 0o644)
	os.Remove(p)
	if err := os.Link(other, p); err != nil {
		t.Fatal(err)
	}
	if _, err := (local{}).Plant(ctx, tg, []byte("three")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(other); string(b) != "keep me" {
		t.Errorf("the other file was changed: %q", b)
	}
	if b, _ := os.ReadFile(p); string(b) != "three" {
		t.Errorf("content %q", b)
	}
	// A folder of that name is left alone.
	os.Remove(p)
	os.Mkdir(p, 0o755)
	if _, err := (local{}).Plant(ctx, tg, []byte("four")); err == nil || !strings.Contains(err.Error(), "folder") {
		t.Errorf("folder: %v", err)
	}
	os.Remove(p)
	// Only an account's own Contacts.
	for _, bad := range []Target{
		{Kind: FileHistory, Folder: filepath.Join(home, "Desktop"), Home: home},
		{Kind: FileHistory, Folder: filepath.Join(home, testFolder)},
		{Kind: TimeMachine, Folder: filepath.Join(home, testFolder), Home: home},
	} {
		if _, err := (local{}).Plant(ctx, bad, []byte("x")); err == nil {
			t.Errorf("planted for %+v", bad)
		}
	}
}

func TestPlantWindowsLinks(t *testing.T) {
	ctx := context.Background()
	root, home := tempHome(t)
	tg := homeTarget(home, "")
	elsewhere := filepath.Join(root, "elsewhere")
	os.Mkdir(elsewhere, 0o755)
	os.WriteFile(filepath.Join(elsewhere, "keep.txt"), []byte("keep me"), 0o644)

	// A junction at the test file's name is removed, not what it leads to.
	p := filepath.Join(home, testFolder, FileName)
	junction(t, p, elsewhere)
	if _, err := (local{}).Plant(ctx, tg, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(elsewhere, "keep.txt")); string(b) != "keep me" {
		t.Error("the folder the junction led to was changed")
	}
	if b, _ := os.ReadFile(p); string(b) != "one" {
		t.Errorf("content %q", b)
	}

	// Contacts itself a junction: nothing is left.
	os.RemoveAll(filepath.Join(home, testFolder))
	junction(t, filepath.Join(home, testFolder), elsewhere)
	if _, err := (local{}).Plant(ctx, tg, []byte("two")); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("Contacts a junction: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(elsewhere, FileName)); err == nil {
		t.Error("a file was left where the junction leads")
	}
	if got, _ := fileHistoryFolder(home); got != "link" {
		t.Errorf("Contacts read as %q", got)
	}
}

// fileHistoryFolder says how the check of Targets sees Contacts.
func fileHistoryFolder(home string) (string, error) {
	there, plain, err := dirState(filepath.Join(home, testFolder))
	switch {
	case err != nil:
		return "", err
	case !there:
		return "none", nil
	case !plain:
		return "link", nil
	}
	return "plain", nil
}

func TestReadBackWindows(t *testing.T) {
	ctx := context.Background()
	root, home := tempHome(t)
	planted := filepath.Join(home, testFolder, FileName)
	store := filepath.Join(root, "E", "FileHistory", "pat", "PC-1", "Data")
	mirror := filepath.Join(store, mirrorRel(planted))
	if err := os.MkdirAll(mirror, 0o755); err != nil {
		t.Fatal(err)
	}
	put := func(name, s string) {
		if err := os.WriteFile(filepath.Join(mirror, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("whitehat restore test (2026_12_11 09_00_00 UTC).txt", "old")
	put("whitehat restore test (2026_12_18 09_00_00 UTC).txt", "new")
	put("report (2026_12_19 09_00_00 UTC).txt", "not ours")
	put("whitehat restore test (2026_12_17 09_00_00 UTC).txt", strings.Repeat("x", 10000))
	tg := homeTarget(home, store)

	copies, at, err := local{}.ReadBack(ctx, tg, planted, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(copies) != 3 || string(copies[0]) != "new" || len(copies[1]) != readMost || string(copies[2]) != "old" {
		t.Errorf("copies: %d %q", len(copies), copies)
	}
	if !at.Equal(time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("at %v", at)
	}
	// The catalogue on the backup disk says when File History last ran.
	conf := filepath.Join(filepath.Dir(store), "Configuration")
	os.MkdirAll(conf, 0o755)
	os.WriteFile(filepath.Join(conf, "Catalog1.edb"), []byte("x"), 0o644)
	ran := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	os.Chtimes(filepath.Join(conf, "Catalog1.edb"), ran, ran)
	if _, at, _ := (local{}).ReadBack(ctx, tg, planted, time.Time{}); !at.Equal(ran) {
		t.Errorf("catalogue: %v", at)
	}

	// Nothing there yet. (The other place, without the FileHistory folder,
	// is straight under the top of a disk, which a test cannot make; fhAlt
	// is tested on its own.)
	none := homeTarget(home, filepath.Join(root, "E3", "FileHistory", "pat", "PC-1", "Data"))
	if _, _, err := (local{}).ReadBack(ctx, none, planted, time.Time{}); !errors.Is(err, ErrWaiting) {
		t.Errorf("none yet: %v", err)
	}

	// A disk that is not plugged in.
	if free := freeDrive(); free != "" {
		away := homeTarget(home, free+`\FileHistory\pat\PC-1\Data`)
		if _, _, err := (local{}).ReadBack(ctx, away, planted, time.Time{}); err == nil || !strings.Contains(err.Error(), "not plugged in") {
			t.Errorf("away: %v", err)
		}
	}

	// A network folder, and a path that is not a test file.
	if _, _, err := (local{}).ReadBack(ctx, homeTarget(home, `\\nas\share\FileHistory\pat`), planted, time.Time{}); err == nil || !strings.Contains(err.Error(), "network") {
		t.Errorf("network: %v", err)
	}
	if _, _, err := (local{}).ReadBack(ctx, tg, filepath.Join(home, testFolder, "secret.txt"), time.Time{}); err == nil {
		t.Error("read for another file")
	}
}

// A link on the backup disk does not lead whitehat out of it.
func TestReadBackWindowsLinks(t *testing.T) {
	ctx := context.Background()
	root, home := tempHome(t)
	planted := filepath.Join(home, testFolder, FileName)
	store := filepath.Join(root, "E", "FileHistory", "pat", "PC-1", "Data")
	mirror := filepath.Join(store, mirrorRel(planted))
	elsewhere := filepath.Join(root, "elsewhere")
	os.MkdirAll(elsewhere, 0o755)
	os.WriteFile(filepath.Join(elsewhere, "whitehat restore test (2026_12_18 09_00_00 UTC).txt"), []byte("not on the disk"), 0o644)
	os.MkdirAll(filepath.Dir(mirror), 0o755)
	junction(t, mirror, elsewhere)
	_, _, err := local{}.ReadBack(ctx, homeTarget(home, store), planted, time.Time{})
	if err == nil || !strings.Contains(err.Error(), "could not be opened") && !strings.Contains(err.Error(), "elsewhere") {
		t.Errorf("mirror a junction: %v", err)
	}
	// A folder above File History's own a junction.
	os.RemoveAll(filepath.Join(root, "E"))
	os.MkdirAll(filepath.Join(root, "E", "FileHistory", "pat"), 0o755)
	os.MkdirAll(filepath.Join(elsewhere, "Data", mirrorRel(planted)), 0o755)
	os.WriteFile(filepath.Join(elsewhere, "Data", mirrorRel(planted), "whitehat restore test (2026_12_18 09_00_00 UTC).txt"), []byte("not on the disk"), 0o644)
	junction(t, filepath.Join(root, "E", "FileHistory", "pat", "PC-1"), elsewhere)
	copies, _, err := local{}.ReadBack(ctx, homeTarget(home, store), planted, time.Time{})
	if err == nil || !strings.Contains(err.Error(), "elsewhere") || len(copies) != 0 {
		t.Errorf("store under a junction: %d %v", len(copies), err)
	}
}

func freeDrive() string {
	for c := 'Z'; c >= 'G'; c-- {
		d := string(c) + ":"
		if _, err := os.Stat(d + `\`); err != nil {
			return d
		}
	}
	return ""
}

func TestWithDrive(t *testing.T) {
	for in, want := range map[string]string{
		`%SystemDrive%\Users\pat`: `C:\Users\pat`,
		`%systemdrive%\Users\pat`: `C:\Users\pat`,
		`D:\Users\pat`:            `D:\Users\pat`,
		`%USERPROFILE%\x`:         "",
		`C:\Users\%x%`:            "",
	} {
		if got := withDrive(in, "C:"); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
