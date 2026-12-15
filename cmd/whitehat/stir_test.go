package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/watch"
)

func TestStirDue(t *testing.T) {
	now := time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC)
	round := now.Add(-10 * time.Minute)
	for _, c := range []struct {
		name  string
		s     stirred
		round time.Time
		acted time.Time
		why   string // "" when no round is due
	}{
		{"nothing since the round", stirred{Alert: round.Add(-time.Minute), Inventory: round.Add(-time.Hour)}, round, time.Time{}, ""},
		{"a warning since", stirred{Alert: now.Add(-time.Minute)}, round, time.Time{}, "warning"},
		{"an inventory since", stirred{Inventory: now.Add(-time.Minute)}, round, time.Time{}, "inventory"},
		{"the charter since", stirred{Charter: now.Add(-time.Minute)}, round, time.Time{}, "CHARTER.md"},
		{"a warning comes first", stirred{Alert: now.Add(-time.Minute), Inventory: now.Add(-time.Minute)}, round, time.Time{}, "warning"},
		{"already acted on", stirred{Alert: now.Add(-time.Minute)}, round, now.Add(-time.Minute), ""},
		{"a round a minute ago", stirred{Alert: now.Add(-30 * time.Second)}, now.Add(-time.Minute), time.Time{}, ""},
		{"no round yet", stirred{Inventory: now.Add(-time.Minute)}, time.Time{}, time.Time{}, "inventory"},
	} {
		do, why := c.s.due(c.round, c.acted, now)
		if do != (c.why != "") || !strings.Contains(why, c.why) {
			t.Errorf("%s: %v %q", c.name, do, why)
		}
	}
}

func TestStirIn(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "inventory"), 0o750)
	now := time.Now()
	put := func(name string, age time.Duration) {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte("{}"), 0o640)
		os.Chtimes(p, now.Add(-age), now.Add(-age))
	}
	put("CHARTER.md", time.Hour)
	put(watch.AlertsName, 2*time.Minute)
	put(filepath.Join("inventory", "pc1-20260304T100000Z.json"), 3*time.Minute)
	put(filepath.Join("inventory", "pc2-20260304T110000Z.json"), 5*time.Second) // still being written
	put(filepath.Join("inventory", "pc2-arriving.part"), time.Minute)           // not an inventory yet
	s := stirIn(dir, now)
	near := func(got time.Time, age time.Duration) bool {
		d := now.Add(-age).Sub(got)
		return d > -2*time.Second && d < 2*time.Second
	}
	if !near(s.Charter, time.Hour) || !near(s.Alert, 2*time.Minute) || !near(s.Inventory, 3*time.Minute) {
		t.Fatalf("read: %+v", s)
	}
	if !near(s.newest(), 2*time.Minute) {
		t.Fatalf("newest: %v", s.newest())
	}
	if got := stirIn(t.TempDir(), now); !got.newest().IsZero() {
		t.Fatalf("an empty folder: %+v", got)
	}
}
