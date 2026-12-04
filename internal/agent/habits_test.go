package agent

import (
	"strings"
	"testing"
	"time"
)

func TestHabits(t *testing.T) {
	env := t.TempDir()
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	m := func(who string, perHour float64, last, at time.Time) Measured {
		return Measured{Key: "ssh-in/srv/" + who, Host: "srv", About: "SSH sign-ins to srv from " + who, PerHour: perHour, Last: last, At: at}
	}
	hosts := map[string]bool{"srv": true}
	sync := func(day int, seen ...Measured) int {
		t.Helper()
		at := t0.Add(time.Duration(day) * 24 * time.Hour)
		n, err := SyncHabits(env, seen, []string{"srv"}, at, at)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	day := func(d int) time.Time { return t0.Add(time.Duration(d) * 24 * time.Hour) }

	// The first time a host is read, its habits are only noted.
	if n := sync(0, m("pc", 700, day(0), day(0)), m("laptop", 0.1, day(0), day(0))); n != 0 {
		t.Fatalf("first reading: %d changes, want 0", n)
	}
	// The same assessment is not compared twice.
	if n, _ := SyncHabits(env, nil, []string{"srv"}, day(0), day(0)); n != 0 {
		t.Fatalf("same assessment again: %d changes, want 0", n)
	}
	// About as often, and a person by hand a little more: no change.
	if n := sync(1, m("pc", 900, day(1), day(1)), m("laptop", 3, day(1), day(1))); n != 0 {
		t.Fatalf("steady: %d changes, want 0", n)
	}
	// Four times as often, and a new host doing it by program.
	if n := sync(2, m("pc", 4000, day(2), day(2)), m("laptop", 3, day(2), day(2)), m("other", 50, day(2), day(2))); n != 2 {
		t.Fatalf("more and new: %d changes, want 2", n)
	}
	said := strings.Join(HabitChanges(env, hosts, day(2)), "\n")
	for _, want := range []string{"from pc are now about 4000 an hour; they were about 800 an hour", "from other began, about 50 an hour"} {
		if !strings.Contains(said, want) {
			t.Errorf("missing %q in:\n%s", want, said)
		}
	}
	// The log still holds pc's sign-ins, but the last is two days old; other
	// is gone from the log; the person's few are never a habit.
	if n := sync(4, m("pc", 3000, day(2), day(4))); n != 2 {
		t.Fatalf("quiet: %d changes, want 2", n)
	}
	said = strings.Join(HabitChanges(env, hosts, day(4)), "\n")
	if !strings.Contains(said, "from pc have stopped") || !strings.Contains(said, "from other have stopped") || strings.Contains(said, "laptop") {
		t.Errorf("quiet, got:\n%s", said)
	}
	// Still quiet: said once. Back again: nothing to say.
	if n := sync(5, m("pc", 2500, day(2), day(5))); n != 0 {
		t.Fatalf("still quiet: %d changes, want 0", n)
	}
	if n := sync(6, m("pc", 3000, day(6), day(6))); n != 0 {
		t.Fatalf("back: %d changes, want 0", n)
	}
	// A change leaves the list after 7 days, and a host outside the charter
	// is not spoken of.
	if got := HabitChanges(env, hosts, day(12)); len(got) != 0 {
		t.Errorf("after 7 days: %v", got)
	}
	if got := HabitChanges(env, map[string]bool{}, day(4)); len(got) != 0 {
		t.Errorf("host not in the charter: %v", got)
	}
}
