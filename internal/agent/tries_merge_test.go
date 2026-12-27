package agent

import (
	"sync"
	"testing"
	"time"
)

// Two programs that fix at the same time, each from the note it read when it
// began, keep each other's tries.
func TestTriesSaveOver(t *testing.T) {
	env := t.TempDir()
	at := time.Date(2026, 12, 2, 3, 0, 0, 0, time.UTC)
	first := Tries{}
	for _, k := range []string{"a", "b", "c", "e"} {
		first.Tried("pc1", k, at, "first")
	}
	if err := first.Save(env); err != nil {
		t.Fatal(err)
	}

	// The other program: tries a again, notes d, drops c and e.
	other := LoadTries(env)
	other.Tried("pc1", "a", at.Add(time.Hour), "other")
	other.Tried("pc1", "d", at.Add(time.Hour), "other")
	other.Keep(map[string]bool{TryID("pc1", "a"): true, TryID("pc1", "b"): true, TryID("pc1", "d"): true})

	// This one, from the same first note: tries a and c again, drops b.
	read := LoadTries(env)
	mine := read.Copy()
	if err := other.Save(env); err != nil {
		t.Fatal(err)
	}
	mine.Tried("pc1", "a", at.Add(2*time.Hour), "mine")
	mine.Tried("pc1", "c", at.Add(2*time.Hour), "mine")
	mine.Keep(map[string]bool{TryID("pc1", "a"): true, TryID("pc1", "c"): true, TryID("pc1", "e"): true})
	if err := mine.SaveOver(env, read); err != nil {
		t.Fatal(err)
	}

	got := LoadTries(env)
	if a := got[TryID("pc1", "a")]; a.N != 3 || a.Said != "mine" {
		t.Errorf("a, tried by both: %+v", a)
	}
	if _, ok := got[TryID("pc1", "b")]; ok {
		t.Error("b, dropped here, is back")
	}
	if c := got[TryID("pc1", "c")]; c.N != 2 {
		t.Errorf("c, tried here and dropped by the other: %+v", c)
	}
	if d := got[TryID("pc1", "d")]; d.N != 1 || d.Said != "other" {
		t.Errorf("d, noted by the other: %+v", d)
	}
	if _, ok := got[TryID("pc1", "e")]; ok {
		t.Error("e, dropped by the other and not tried here, is back")
	}
	if len(got) != 3 {
		t.Errorf("the note: %+v", got)
	}

	// Alone, SaveOver is Save.
	read = LoadTries(env)
	mine = read.Copy()
	mine.Tried("pc1", "d", at.Add(3*time.Hour), "again")
	if err := mine.SaveOver(env, read); err != nil {
		t.Fatal(err)
	}
	if d := LoadTries(env)[TryID("pc1", "d")]; d.N != 2 || d.Said != "again" {
		t.Errorf("d alone: %+v", d)
	}
}

// Many programs that note a try at the same moment: every one is in the note.
func TestTriesAtTheSameMoment(t *testing.T) {
	env := t.TempDir()
	at := time.Date(2026, 12, 2, 3, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		read := LoadTries(env)
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			mine := read.Copy()
			mine.Tried("pc1", key, at, "said")
			mine.Tried("pc1", "all", at, "said")
			if err := mine.SaveOver(env, read); err != nil {
				t.Error(err)
			}
		}(string(rune('a' + i)))
	}
	wg.Wait()
	got := LoadTries(env)
	if len(got) != 17 || got[TryID("pc1", "all")].N != 16 {
		t.Errorf("%d findings, the shared one tried %d times", len(got), got[TryID("pc1", "all")].N)
	}
}
