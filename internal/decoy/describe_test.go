package decoy

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Describe names every record for the person who is asked to TRUST a list
// an earlier version wrote; Adopt writes that list again unchanged, and
// leaves alone a list that Load refuses.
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

	before, _ := os.ReadFile(list)
	if err := Adopt(list); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(list)
	if !bytes.Equal(before, after) {
		t.Errorf("Adopt changed the list:\n%s\n----\n%s", before, after)
	}

	bad := []byte(`[{"path":"\\\\server\\share\\x.txt","size":1}]`)
	if err := os.WriteFile(list, bad, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Adopt(list); err == nil {
		t.Error("Adopt took a list that Load refuses")
	}
	if b, _ := os.ReadFile(list); !bytes.Equal(b, bad) {
		t.Errorf("a refused list was written again: %s", b)
	}
}
