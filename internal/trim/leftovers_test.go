package trim

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// A write cut short leaves its passing file behind for good. Trimming takes
// the old ones away and nothing else that only looks alike.
func TestLeftovers(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	old, fresh := now.Add(-3*24*time.Hour), now.Add(-time.Minute)
	put := func(rel string, at time.Time) {
		t.Helper()
		full := filepath.Join(env, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(full, at, at); err != nil {
			t.Fatal(err)
		}
	}
	put(".watch-status.json.2562430493.tmp", old)
	put(filepath.Join("reports", ".latest.json.0a1b2c3d4e5f.tmp"), old)
	put(".watch-status.json.1111111111.tmp", fresh) // a write under way
	put("notes.tmp", old)                           // the owner's own
	put(".hidden.tmp", old)
	put("watch-status.json", old)
	put(filepath.Join("mine", ".a.json.123456789.tmp"), old) // not a folder of whitehat's

	want := []string{".watch-status.json.2562430493.tmp", filepath.Join("reports", ".latest.json.0a1b2c3d4e5f.tmp")}
	got := leftovers(env, now)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("leftovers: %v, want %v", got, want)
	}

	res := Run(Options{Env: env, Days: 30, Now: now})
	if res.Suspended != "" || len(res.Problems) != 0 {
		t.Fatalf("the run: %+v", res)
	}
	for _, rel := range want {
		if _, err := os.Stat(filepath.Join(env, rel)); err == nil {
			t.Errorf("%s is still there", rel)
		}
	}
	for _, rel := range []string{".watch-status.json.1111111111.tmp", "notes.tmp", ".hidden.tmp", "watch-status.json", filepath.Join("mine", ".a.json.123456789.tmp")} {
		if _, err := os.Stat(filepath.Join(env, rel)); err != nil {
			t.Errorf("%s was taken away", rel)
		}
	}
	// Looking only removes nothing.
	put(".watch-status.json.2562430493.tmp", old)
	if res := Run(Options{Env: env, Days: 30, Now: now, DryRun: true}); len(res.Removed) != 1 {
		t.Errorf("a dry run lists %v", res.Removed)
	}
	if _, err := os.Stat(filepath.Join(env, ".watch-status.json.2562430493.tmp")); err != nil {
		t.Error("a dry run removed a file")
	}
}
