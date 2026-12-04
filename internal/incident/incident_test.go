package incident

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func TestCaseFile(t *testing.T) {
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "inventory"), 0o750)
	os.WriteFile(filepath.Join(env, "inventory", "pc1-a.json"), []byte("one"), 0o640)
	os.WriteFile(filepath.Join(env, "inventory", "pc1-b.json"), []byte("two"), 0o640)

	if _, err := New("../x", "you", nil, now); err == nil {
		t.Fatal("a host name with a path in it was accepted")
	}
	c, err := New("pc1", "assessment", []string{"an event log was cleared", "a new\x1b[31m administrator account appeared"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(strings.Join(c.Signs, ""), 0x1b) {
		t.Error("a control character was kept in a sign")
	}
	for _, f := range []string{"inventory/pc1-a.json", "inventory/pc1-b.json"} {
		e, err := Hash(env, f)
		if err != nil {
			t.Fatal(err)
		}
		c.Evidence = append(c.Evidence, e)
	}
	if _, err := Hash(env, "../outside.txt"); err == nil {
		t.Error("a file outside the folder was hashed")
	}
	if err := c.Save(env); err != nil {
		t.Fatal(err)
	}
	// Other files in the folder are not cases.
	os.WriteFile(filepath.Join(env, Dir, "notes.json"), []byte(`{"id":"notes","host":"pc1"}`), 0o640)
	os.WriteFile(filepath.Join(env, Dir, "20261203T1200Z-pc9.json"), []byte(`{"id":"other","host":"pc9","opened":"2026-12-03T12:00:00Z"}`), 0o640)
	got := Load(env)
	if len(got) != 1 || got[0].ID != "20261203T1200Z-pc1" || len(got[0].Evidence) != 2 {
		t.Fatalf("loaded %+v", got)
	}
	if ValidID("20261203T1200Z-..") || ValidID("../20261203T1200Z-pc1") || !ValidID(c.ID) {
		t.Error("ValidID")
	}

	// The evidence is checked against the files as they are now.
	os.WriteFile(filepath.Join(env, "inventory", "pc1-a.json"), []byte("changed"), 0o640)
	os.Remove(filepath.Join(env, "inventory", "pc1-b.json"))
	if v := c.Verify(env); v[0] != "CHANGED" || v[1] != "MISSING" {
		t.Errorf("verify: %v", v)
	}

	if err := c.Mark("reboot", "you", "", now); err == nil || !strings.Contains(err.Error(), "isolate, collect, explain") {
		t.Errorf("an unknown step: %v", err)
	}
	if err := c.Mark("accounts", "you", "changed\nall of them", now); err != nil {
		t.Fatal(err)
	}
	c.Mark("accounts", "you", "again", now)
	if d, total := c.Progress(); d != 1 || total != len(Steps) || c.Done[0].Note != "changed all of them" {
		t.Errorf("progress %d of %d, %+v", d, total, c.Done)
	}
	if n, _ := c.Next(); n.ID != "isolate" {
		t.Errorf("next is %s", n.ID)
	}
	if err := c.Close("  ", now); err == nil {
		t.Error("closed without a note")
	}
	text := c.Text(env, "home")
	for _, want := range []string{"Case 20261203T1200Z-pc1 on pc1 (open)", "[x] 4.", "marked by you", "CHANGED", "MISSING", "whitehat case -env home -close 20261203T1200Z-pc1", "Take pc1 off the network", "whitehat isolate -env home"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	if err := c.Close("a false alarm: I cleared the log myself", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := c.Mark("collect", "you", "", now); err == nil {
		t.Error("a step was marked on a closed case")
	}
	if !strings.Contains(c.Text(env, "home"), "How it ended, in your words: a false alarm") {
		t.Error("the closed case does not say how it ended")
	}
}

// whitehat marks only what the folder shows, and "confirm" only after the
// inventory and the owner's answers are in.
func TestSee(t *testing.T) {
	c, _ := New("pc1", "assessment", []string{"a", "b"}, now)
	c.Keys = []string{"events/pc1/log-cleared", "change/pc1/admins"}
	f := Facts{Local: "pc1", Watching: -1, Collected: map[string]time.Time{"pc1": now.Add(-time.Hour)}, Decided: map[string]bool{}, Likely: map[string]bool{"pc1": true}}
	if m := c.See(f, now); len(m) != 0 {
		t.Fatalf("marked %v with nothing done", m)
	}
	f.Isolated = true
	f.Collected["pc1"] = now.Add(time.Hour)
	f.Decided["events/pc1/log-cleared"] = true
	if m := strings.Join(c.See(f, now.Add(2*time.Hour)), " "); m != "isolate collect" {
		t.Fatalf("marked %q", m)
	}
	// Answered, assessed again, no longer likely, but still cut off: not confirmed.
	f.Decided["change/pc1/admins"] = true
	f.Assessed, f.Likely = now.Add(2*time.Hour), map[string]bool{}
	if m := strings.Join(c.See(f, now.Add(3*time.Hour)), " "); m != "explain" {
		t.Fatalf("marked %q", m)
	}
	f.Isolated = false
	if m := strings.Join(c.See(f, now.Add(3*time.Hour)), " "); m != "confirm" {
		t.Fatalf("marked %q", m)
	}
	for _, d := range c.Done {
		if d.By != "whitehat" || d.Note == "" {
			t.Errorf("%+v", d)
		}
	}
	// Another host's isolation says nothing about this one.
	o, _ := New("pc2", "watch", nil, now)
	if m := o.See(Facts{Local: "pc1", Isolated: true}, now); len(m) != 0 {
		t.Errorf("marked %v on another host", m)
	}
}

func TestWanted(t *testing.T) {
	a, _ := New("pc1", "assessment", []string{"x", "y"}, now)
	if !Wanted(nil, "pc1", []string{"x", "y"}, time.Time{}) {
		t.Error("no case yet")
	}
	if Wanted([]Case{*a}, "pc1", []string{"x", "y", "z"}, now.Add(time.Hour)) {
		t.Error("a second case while one is open")
	}
	if !Wanted([]Case{*a}, "pc2", []string{"x"}, time.Time{}) {
		t.Error("another host")
	}
	a.Close("explained", now.Add(time.Hour))
	if Wanted([]Case{*a}, "pc1", []string{"x", "y"}, now) {
		t.Error("the same signs opened a closed case again")
	}
	if !Wanted([]Case{*a}, "pc1", []string{"x", "z"}, time.Time{}) {
		t.Error("a new sign after closing")
	}
	if !Wanted([]Case{*a}, "pc1", []string{"x"}, now.Add(2*time.Hour)) {
		t.Error("an alert after closing")
	}
}
