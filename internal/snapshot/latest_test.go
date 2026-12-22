package snapshot

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func put(t *testing.T, dir, name, host string, at time.Time, user string) {
	t.Helper()
	s := &Snapshot{Schema: Schema, Host: host, CollectedAt: at, Platform: "linux",
		Tables: map[string]Table{"users": {Source: "osquery", Rows: []map[string]string{{"username": user}}}}}
	if err := s.Save(filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

// The remembered answer is the answer of reading every file, also after a
// file was added, changed or removed, and what a caller does to a snapshot
// it was given reaches nobody else.
func TestLatestRemembersAndNotices(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	now := t0.Add(48 * time.Hour)
	same := func(when string) map[string]*Snapshot {
		t.Helper()
		got, gp, err := LoadLatest(dir, now)
		if err != nil {
			t.Fatal(err)
		}
		hist, wp, err := LoadHistory(dir, now)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := Newest(hist)
		if len(got) != len(want) || len(gp) != len(wp) {
			t.Fatalf("%s: %d hosts and %d problems, want %d and %d (%v)", when, len(got), len(gp), len(want), len(wp), gp)
		}
		for h, w := range want {
			g := got[h]
			if g == nil || g.File != w.File || g.SHA256 != w.SHA256 || !reflect.DeepEqual(g.Tables["users"].Rows, w.Tables["users"].Rows) {
				t.Fatalf("%s: %s is %+v, want %s", when, h, g, w.File)
			}
		}
		return got
	}
	put(t, dir, "a-1.json", "a", t0, "one")
	put(t, dir, "a-2.json", "a", t0.Add(time.Hour), "two")
	put(t, dir, "b-1.json", "b", t0, "bee")
	put(t, dir, "b-0.json", "b", t0, "first name wins a tie")
	put(t, dir, "c-9.json", "c", now.Add(72*time.Hour), "from the future")
	got := same("first look")
	if got["a"].Tables["users"].Rows[0]["username"] != "two" || got["b"].Tables["users"].Rows[0]["username"] != "first name wins a tie" || got["c"] != nil {
		t.Fatalf("first look: %+v", got)
	}

	// A caller cleans its copy in place.
	got["a"].Tables["users"].Rows[0]["username"] = "changed by a caller"
	got["a"].Tables["new"] = Table{}
	if again := same("after a caller changed its copy"); again["a"].Tables["users"].Rows[0]["username"] != "two" || again["a"].Has("new") {
		t.Fatalf("a caller's change reached the next one: %+v", again["a"].Tables)
	}

	put(t, dir, "a-3.json", "a", t0.Add(2*time.Hour), "three")
	if got := same("a newer file"); got["a"].Tables["users"].Rows[0]["username"] != "three" {
		t.Fatalf("the newer file was not noticed")
	}
	put(t, dir, "a-3.json", "a", t0.Add(2*time.Hour), "three, written again and longer")
	if got := same("the file changed"); got["a"].Tables["users"].Rows[0]["username"] != "three, written again and longer" {
		t.Fatalf("the change was not noticed")
	}
	if err := removeFile(filepath.Join(dir, "a-3.json")); err != nil {
		t.Fatal(err)
	}
	if got := same("the file is gone"); got["a"].Tables["users"].Rows[0]["username"] != "two" {
		t.Fatalf("the removal was not noticed")
	}
	if err := writeFile(filepath.Join(dir, "broken.json"), "{"); err != nil {
		t.Fatal(err)
	}
	same("a file that is no inventory")
	same("and once more, remembered")
}

func removeFile(p string) error { return os.Remove(p) }

func writeFile(p, s string) error { return os.WriteFile(p, []byte(s), 0o600) }
