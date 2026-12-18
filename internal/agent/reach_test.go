package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A round reads another host again only where the charter lets it, when the
// inventory is a day old, and not again within six hours of a read that
// failed.
func TestReadDue(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	old, fresh := now.Add(-30*time.Hour), now.Add(-2*time.Hour)
	for _, c := range []struct {
		name string
		h    Host
		want bool
	}{
		{"old, allowed", Host{Name: "pc2", Reads: true, Collected: old}, true},
		{"never collected", Host{Name: "pc2", Reads: true}, true},
		{"fresh", Host{Name: "pc2", Reads: true, Collected: fresh}, false},
		{"not allowed", Host{Name: "pc2", Collected: old}, false},
		{"this computer", Host{Name: "pc1", Reads: true, Local: true, Collected: old}, false},
		{"failed an hour ago", Host{Name: "pc2", Reads: true, Collected: old, Reach: Reached{ReadTried: now.Add(-time.Hour), ReadFailed: now.Add(-time.Hour)}}, false},
		{"failed seven hours ago", Host{Name: "pc2", Reads: true, Collected: old, Reach: Reached{ReadTried: now.Add(-7 * time.Hour), ReadFailed: now.Add(-7 * time.Hour)}}, true},
		{"worked an hour ago, still old", Host{Name: "pc2", Reads: true, Collected: old, Reach: Reached{ReadTried: now.Add(-time.Hour)}}, true},
		// A fix is confirmed by reading the host again: once after the fix,
		// then every six hours while no inventory has confirmed it.
		{"fresh, a fix not confirmed", Host{Name: "pc2", Reads: true, Collected: fresh, Unconfirmed: now.Add(-time.Hour)}, true},
		{"read since the fix", Host{Name: "pc2", Reads: true, Collected: fresh, Unconfirmed: now.Add(-time.Hour), Reach: Reached{ReadTried: now.Add(-30 * time.Minute)}}, false},
		{"read since the fix, seven hours ago", Host{Name: "pc2", Reads: true, Collected: fresh, Unconfirmed: now.Add(-8 * time.Hour), Reach: Reached{ReadTried: now.Add(-7 * time.Hour)}}, true},
		{"a fix not confirmed, not allowed", Host{Name: "pc2", Collected: fresh, Unconfirmed: now.Add(-time.Hour)}, false},
		// An inventory an older whitehat made is read again after an upgrade.
		{"fresh, read by an older version", Host{Name: "pc2", Reads: true, Collected: fresh, ReadBy: "0.1", Behind: true}, true},
		{"read by an older version, not allowed", Host{Name: "pc2", Collected: fresh, ReadBy: "0.1", Behind: true}, false},
		// While whitehat here waits to follow a release, the host that may run
		// it first is read about once an hour.
		{"may lead, read an hour ago", Host{Name: "pc2", Reads: true, Collected: now.Add(-time.Hour), Lead: true}, true},
		{"may lead, read twenty minutes ago", Host{Name: "pc2", Reads: true, Collected: now.Add(-20 * time.Minute), Lead: true}, false},
		{"may lead, not allowed", Host{Name: "pc2", Collected: now.Add(-time.Hour), Lead: true}, false},
		{"may lead, failed an hour ago", Host{Name: "pc2", Reads: true, Collected: now.Add(-2 * time.Hour), Lead: true, Reach: Reached{ReadTried: now.Add(-time.Hour), ReadFailed: now.Add(-time.Hour)}}, false},
	} {
		if got, why := ReadDue(c.h, now); got != c.want || (got && !strings.Contains(why, c.h.Name)) {
			t.Errorf("%s: %v %q", c.name, got, why)
		}
	}
}

func TestAwayDue(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	h := Host{Name: "pc2", Fixes: true}
	if !AwayDue(h, false, now) || !AwayDue(h, true, now) {
		t.Error("a host never looked at is not due")
	}
	h.Reach.FixTried = now.Add(-10 * time.Minute)
	if AwayDue(h, false, now) {
		t.Error("looked at ten minutes ago, and due again")
	}
	if !AwayDue(h, true, now) {
		t.Error("the updaters wait for the quick look")
	}
	h.Reach.FixTried, h.Reach.FixWhy = now.Add(-2*time.Hour), "unreachable"
	if AwayDue(h, false, now) {
		t.Error("a host that could not be reached is tried again within six hours")
	}
	h.Fixes = false
	h.Reach = Reached{}
	if AwayDue(h, false, now) {
		t.Error("a host the charter does not name is due")
	}
}

// The notes are kept per host and per task, and a task is not started again
// within six hours.
func TestReachNotes(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	if err := NoteReach(env, "pc2", func(r *Reached) { r.ReadTried, r.ReadFailed = now, now }); err != nil {
		t.Fatal(err)
	}
	if err := NoteReach(env, "pc3", func(r *Reached) { r.FixWhy = "no-admin" }); err != nil {
		t.Fatal(err)
	}
	NoteReach(env, "pc2", func(r *Reached) { r.ReadFailed = time.Time{} })
	all := LoadReach(env)
	if !all["pc2"].ReadTried.Equal(now) || !all["pc2"].ReadFailed.IsZero() || all["pc3"].FixWhy != "no-admin" {
		t.Errorf("notes: %+v", all)
	}
	if !ReviveDue(env, "whitehat live watch", now) {
		t.Error("a task never started is not due")
	}
	NoteRevived(env, "whitehat live watch", now)
	if ReviveDue(env, "whitehat live watch", now.Add(time.Hour)) || !ReviveDue(env, "whitehat live watch", now.Add(7*time.Hour)) {
		t.Error("the six hours between two starts are not kept")
	}
	if !ReviveDue(env, "whitehat auto remediation", now) {
		t.Error("one task's start holds another back")
	}
}

// The list tells the owner when reading by itself keeps failing, and does
// not ask them to collect from a host whitehat reads itself.
func TestNeedsReach(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	s := State{Now: now, Env: "E", MaxAge: 7, Hosts: []Host{
		{Name: "pc1", OS: "windows", Collector: "osquery", Local: true, Collected: now},
		{Name: "pc2", OS: "windows", Collector: "osquery", Collected: now.Add(-50 * time.Hour), Reads: true, Fixes: true,
			Reach: Reached{ReadTried: now.Add(-time.Hour), ReadFailed: now.Add(-49 * time.Hour), FixWhy: "no-admin"}},
		{Name: "pc3", OS: "windows", Collector: "osquery", Collected: now.Add(-time.Hour), Reads: true},
	}, Follow: []Follow{{Host: "pc3", Title: "x", State: "waiting", Key: "k"}, {Host: "pc1", Title: "y", State: "waiting", Key: "k2"}}}
	kinds := map[string]Need{}
	for _, n := range Needs(s, true) {
		kinds[n.Kind+" "+n.Host] = n
	}
	if n, ok := kinds["reach pc2"]; !ok || !strings.Contains(n.Text, "since 2026-12-13 11:00 UTC") || !strings.Contains(n.How, "recheck -env E -host pc2") {
		t.Errorf("reach: %+v", kinds)
	}
	if n, ok := kinds["reach-fix pc2"]; !ok || !strings.Contains(n.Text, "no administrator rights") {
		t.Errorf("reach-fix: %+v", kinds)
	}
	if _, ok := kinds["confirm pc3"]; ok {
		t.Error("the owner is asked to collect from a host whitehat reads itself")
	}
	if _, ok := kinds["confirm pc1"]; !ok {
		t.Error("the fix on this computer is no longer followed")
	}
	// Steps beyond the folder change the heading of the round.
	r := Round{At: now, Steps: []Step{{ID: "read", Why: "w", OK: true}}}
	if strings.Contains(r.Text(), "reached no host") || !strings.Contains(r.Text(), "read another host again") {
		t.Errorf("round text: %s", r.Text())
	}
	r.Steps = []Step{{ID: "assess", Why: "w", OK: true}}
	if !strings.Contains(r.Text(), "reached no host") {
		t.Errorf("round text: %s", r.Text())
	}
}

// A time that was never set is left out of the note.
func TestReachNoteIsShort(t *testing.T) {
	env := t.TempDir()
	NoteReach(env, "pc2", func(r *Reached) { r.ReadTried = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC) })
	b, _ := os.ReadFile(filepath.Join(env, Dir, reachFile))
	if strings.Contains(string(b), "0001-01-01") || !strings.Contains(string(b), "read_tried") {
		t.Errorf("note: %s", b)
	}
}
