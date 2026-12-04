package charter

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSetShareDecisions(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	tpl, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "templates", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, ending := range []string{"\n", "\r\n"} {
		dir := t.TempDir()
		path := filepath.Join(dir, "CHARTER.md")
		orig := strings.ReplaceAll(strings.ReplaceAll(string(tpl), "\r\n", "\n"), "\n", ending)
		// Start without the row, whatever the template says.
		var kept []string
		for _, l := range strings.Split(orig, "\n") {
			if !shareRowRe.MatchString(l) {
				kept = append(kept, l)
			}
		}
		orig = strings.Join(kept, "\n")
		os.WriteFile(path, []byte(orig), 0o640)

		if err := SetShareDecisions(path, true, now); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil || c.Rules.ShareDecisions != "pool" {
			t.Fatalf("on: %v %v", c, err)
		}
		on, _ := os.ReadFile(path)
		// One line more, and every old line still there in order.
		if got, want := strings.Count(string(on), "\n"), strings.Count(orig, "\n")+1; got != want {
			t.Errorf("lines: %d, want %d", got, want)
		}
		if strings.Replace(string(on), "| share_decisions | pool |"+ending, "", 1) != orig {
			t.Error("something besides the one row changed")
		}
		if err := SetShareDecisions(path, false, now); err != nil {
			t.Fatal(err)
		}
		off, _ := os.ReadFile(path)
		if string(off) != strings.Replace(string(on), "| share_decisions | pool |"+ending, "| share_decisions | off |"+ending, 1) {
			t.Error("switching off must change that row only")
		}
		// The same value again writes nothing.
		before, _ := os.Stat(path)
		SetShareDecisions(path, false, now.Add(time.Hour))
		if after, _ := os.Stat(path); !after.ModTime().Equal(before.ModTime()) {
			t.Error("no change must not rewrite the file")
		}
		log, _ := os.ReadFile(filepath.Join(dir, ChangesLog))
		if strings.Count(string(log), "\n") != 2 || !strings.Contains(string(log), "off -> pool") || !strings.Contains(string(log), "pool -> off") {
			t.Errorf("log: %q", log)
		}
	}
	// The other switch row: one row, and the sharing rule stays as it was.
	ndir := t.TempDir()
	npath := filepath.Join(ndir, "CHARTER.md")
	os.WriteFile(npath, tpl, 0o640)
	was, _ := Load(npath)
	if err := SetNotifications(npath, true, "the Settings page", now); err != nil {
		t.Fatal(err)
	}
	c, err := Load(npath)
	if err != nil || c.Rules.Notifications != "urgent" || c.Rules.ShareDecisions != was.Rules.ShareDecisions || c.Rules.AutoActions != was.Rules.AutoActions {
		t.Fatalf("notifications on: %+v %v", c, err)
	}
	got, _ := os.ReadFile(npath)
	if strings.Count(string(got), "\n| notifications | urgent |") != 1 || len(got) <= len(tpl) {
		t.Error("the notifications row was not added once")
	}
	SetNotifications(npath, false, "the Settings page", now)
	if c, _ := Load(npath); c.Rules.Notifications != "off" {
		t.Error("notifications did not go off")
	}
	if log, _ := os.ReadFile(filepath.Join(ndir, ChangesLog)); !strings.Contains(string(log), "notifications: off -> urgent (the owner, from the Settings page)") {
		t.Errorf("log: %q", log)
	}

	// A charter with problems is left alone.
	dir := t.TempDir()
	path := filepath.Join(dir, "CHARTER.md")
	os.WriteFile(path, []byte("# nothing here\n"), 0o640)
	if SetShareDecisions(path, true, now) == nil {
		t.Error("a broken charter was changed")
	}
	if b, _ := os.ReadFile(path); string(b) != "# nothing here\n" {
		t.Error("a broken charter was written")
	}
}
