package decoy

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Describe names every record for the person who is asked to TRUST a list;
// Adopt then writes exactly the records that were shown, even when the file
// was changed in between.
func TestDescribeAndAdopt(t *testing.T) {
	list := filepath.Join(t.TempDir(), ListName)
	added, _, err := Plant(list, t.TempDir(), now)
	if err != nil || len(added) != 2 {
		t.Fatal(added, err)
	}
	recs, err := Load(list)
	if err != nil {
		t.Fatal(err)
	}
	recs[0].Audited = true
	recs = append(recs,
		Record{Kind: KindAccount, Name: AccountNames[0], Planted: now},
		Record{Kind: KindAuditPolicy, SwitchedOn: true, Planted: now})
	if err := save(list, recs); err != nil {
		t.Fatal(err)
	}

	lines := Describe(recs)
	if len(lines) != len(recs) {
		t.Fatalf("%d lines for %d records: %q", len(lines), len(recs), lines)
	}
	day := now.Format("2006-01-02")
	for i, want := range []string{
		"decoy file " + added[0].Path,
		"decoy file " + added[1].Path,
		"decoy account " + AccountNames[0] + ", created " + day,
		"whitehat switched it on",
	} {
		if !strings.Contains(lines[i], want) {
			t.Errorf("line %d %q does not say %q", i, lines[i], want)
		}
	}
	if !strings.Contains(lines[0], "reads audited") || strings.Contains(lines[1], "reads audited") {
		t.Errorf("audited files not told apart: %q", lines[:2])
	}

	// The person was shown recs. Before they type TRUST, a program running
	// as them rewrites the file to name a file of its choosing.
	shown, _ := os.ReadFile(list)
	evil := append([]Record(nil), recs...)
	evil[1].Path = filepath.Join(filepath.Dir(added[1].Path), "important.docx")
	b, _ := json.Marshal(evil)
	if err := os.WriteFile(list, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Adopt(list, recs); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(list); !bytes.Equal(shown, after) {
		t.Errorf("Adopt did not write what was shown:\n%s\n----\n%s", shown, after)
	}

	// An empty list is taken away.
	if err := Adopt(list, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(list); !os.IsNotExist(err) {
		t.Errorf("an empty list was kept: %v", err)
	}
}

// Load refuses a path whitehat would never write: one with a ".." part, or
// with a character that changes how the line looks on the screen.
func TestLoadRefusesPathsThatLookLikeOthers(t *testing.T) {
	root := "/home/me/docs"
	if runtime.GOOS == "windows" {
		root = `C:\Users\me\Documents`
	}
	sep := string(filepath.Separator)
	for _, p := range []string{
		root + sep + "passwords-backup.txt\r  decoy file " + root + sep + "x",
		root + sep + "a\x1b[0m.txt",
		root + sep + "a\u202etxt.exe",
		root + sep + ".." + sep + "passwords-backup.txt",
		root + sep + "." + sep + "passwords-backup.txt",
		root + sep + sep + "passwords-backup.txt",
	} {
		list := filepath.Join(t.TempDir(), ListName)
		b, _ := json.Marshal([]Record{{Path: p, Size: 1}})
		if err := os.WriteFile(list, b, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(list); err == nil {
			t.Errorf("Load took %q", p)
		}
	}
	list := filepath.Join(t.TempDir(), ListName)
	b, _ := json.Marshal([]Record{{Path: root + sep + "passwords-backup.txt", Size: 1}})
	if err := os.WriteFile(list, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(list); err != nil {
		t.Errorf("Load refused a plain path: %v", err)
	}
}

// On Windows the list of this computer carries a note of what whitehat
// wrote. A list without the note (an earlier version's), or one that differs
// from it, is not taken for whitehat's own even when only administrators can
// change it.
func TestUntrustedNote(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the note is kept on Windows only")
	}
	none := func(string) string { return "" }
	list := filepath.Join(t.TempDir(), ListName)
	if why := untrusted(list, none); why != "" {
		t.Errorf("no list: %q", why)
	}
	recs := []Record{{Path: `C:\Users\me\Documents\passwords-backup.txt`, Size: 1, Planted: now}}
	if err := write(list, recs, false); err != nil {
		t.Fatal(err)
	}
	if why := untrusted(list, none); !strings.Contains(why, "no note") {
		t.Errorf("a list written without the note: %q", why)
	}
	if err := write(list, recs, true); err != nil {
		t.Fatal(err)
	}
	if why := untrusted(list, none); why != "" {
		t.Errorf("whitehat's own list: %q", why)
	}
	if why := untrusted(list, func(p string) string {
		if p == list {
			return "Users may change it"
		}
		return ""
	}); why != "Users may change it" {
		t.Errorf("a list others may change: %q", why)
	}
	b, _ := os.ReadFile(list)
	if err := os.WriteFile(list, bytes.Replace(b, []byte("passwords-backup"), []byte("important-thesis"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	if why := untrusted(list, none); !strings.Contains(why, "not the list whitehat last wrote") {
		t.Errorf("a changed list: %q", why)
	}
	if err := write(list, nil, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(noteOf(list)); !os.IsNotExist(err) {
		t.Errorf("the note outlived the list: %v", err)
	}
	if Untrusted(list) != "" {
		t.Error("a list elsewhere than ListPath was judged")
	}
}

// Decoys are planted with administrator rights, so never through a junction.
func TestPlantRefusesJunction(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions are Windows'")
	}
	plain := t.TempDir()
	link := filepath.Join(t.TempDir(), "docs")
	if out, err := exec.Command("cmd", "/d", "/c", "mklink", "/J", link, plain).CombinedOutput(); err != nil {
		t.Skipf("no junction: %v %s", err, out)
	}
	list := filepath.Join(t.TempDir(), ListName)
	for _, dir := range []string{link, filepath.Join(link, ".")} {
		if added, _, err := Plant(list, dir, now); err == nil || len(added) > 0 {
			t.Errorf("planted through the junction %s: %v %v", dir, added, err)
		}
	}
	if added, _, err := Plant(list, plain, now); err != nil || len(added) != 2 {
		t.Errorf("a plain folder: %v %v", added, err)
	}
}
