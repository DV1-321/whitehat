package decoy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

func status(t *testing.T, list string) map[string]string {
	t.Helper()
	rows, err := Check(list)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range rows {
		out[filepath.Base(r["path"])] = r["status"]
	}
	return out
}

func TestPlantCheckRemove(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(t.TempDir(), "sub", ListName)
	if rows, err := Check(list); rows != nil || err != nil {
		t.Fatalf("no list: %v %v", rows, err)
	}
	// A file that is already there is never overwritten.
	mine := filepath.Join(dir, names[0])
	if err := os.WriteFile(mine, []byte("my real notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	added, skipped, err := Plant(list, dir, time.Now())
	if err != nil || len(added) != 1 || len(skipped) != 1 {
		t.Fatalf("plant: %v %v %v", added, skipped, err)
	}
	if b, _ := os.ReadFile(mine); string(b) != "my real notes" {
		t.Fatal("an existing file was overwritten")
	}
	planted := added[0].Path
	if b, _ := os.ReadFile(planted); !strings.HasPrefix(string(b), "site,username,password\n") || len(b) < 200 {
		t.Errorf("filler = %q", b)
	}
	if st := status(t, list); len(st) != 1 || st[names[1]] != Intact {
		t.Fatalf("status = %v", st)
	}
	// Planting again adds nothing.
	if added, _, err := Plant(list, dir, time.Now()); err != nil || len(added) != 0 {
		t.Errorf("second plant: %v %v", added, err)
	}

	// Changed: the content is rewritten, as ransomware would.
	if err := os.WriteFile(planted, []byte("encrypted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := status(t, list); st[names[1]] != Changed {
		t.Errorf("after rewrite: %v", st)
	}
	// A changed decoy is left on disk by Remove, and the list is emptied.
	removed, left, err := Remove(ctx, list, nil)
	if err != nil || len(removed) != 0 || len(left) != 1 {
		t.Errorf("remove: %v %v %v", removed, left, err)
	}
	if _, err := os.Stat(planted); err != nil {
		t.Error("a changed decoy was deleted")
	}
	if rows, _ := Check(list); rows != nil {
		t.Errorf("list not emptied: %v", rows)
	}

	// Missing, then a clean remove of an intact one.
	os.Remove(planted)
	added, _, _ = Plant(list, dir, time.Now())
	os.Remove(added[0].Path)
	if st := status(t, list); st[names[1]] != Missing {
		t.Errorf("after delete: %v", st)
	}
	Remove(ctx, list, nil)
	added, _, _ = Plant(list, dir, time.Now())
	if removed, left, _ := Remove(ctx, list, nil); len(removed) != 1 || len(left) != 0 {
		t.Errorf("clean remove: %v %v", removed, left)
	}
	if _, err := os.Stat(added[0].Path); err == nil {
		t.Error("an intact decoy was not deleted")
	}
}

// A list that names more files than allowed is refused whole: a tampered list
// cannot make the collector walk the disk.
func TestListLimit(t *testing.T) {
	list := filepath.Join(t.TempDir(), ListName)
	body := "[" + strings.Repeat(`{"path":"x"},`, MaxDecoys) + `{"path":"x"}]`
	os.WriteFile(list, []byte(body), 0o644)
	if _, err := Check(list); err == nil {
		t.Error("an oversized list was accepted")
	}
	os.WriteFile(list, []byte("not json"), 0o644)
	if _, err := Check(list); err == nil {
		t.Error("a broken list was accepted")
	}
}

// What a person was shown is what is kept: the list is taken only while its
// bytes still have the SHA-256 they approved.
func TestShownAndLoadShown(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(t.TempDir(), ListName)
	if recs, sum, err := Shown(list); recs != nil || sum != "" || err != nil {
		t.Fatalf("no list: %v %q %v", recs, sum, err)
	}
	if _, err := LoadShown(list, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "no decoy list") {
		t.Errorf("no list: %v", err)
	}
	if _, _, err := Plant(list, dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	recs, sum, err := Shown(list)
	if err != nil || len(recs) == 0 || len(sum) != 64 {
		t.Fatalf("shown: %d %q %v", len(recs), sum, err)
	}
	if got, err := LoadShown(list, strings.ToUpper(sum)); err != nil || len(got) != len(recs) {
		t.Errorf("same list: %d %v", len(got), err)
	}
	// Changed after it was shown: refused.
	b, _ := os.ReadFile(list)
	os.WriteFile(list, append(b, ' '), 0o644)
	if got, err := LoadShown(list, sum); got != nil || err == nil || !strings.Contains(err.Error(), "changed after you looked") {
		t.Errorf("changed list: %v %v", got, err)
	}
}
