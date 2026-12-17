package charter

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"whitehat/internal/seal"
	"whitehat/internal/testutil"
)

var autoRowRe = regexp.MustCompile(`(?m)^\| auto_actions \|[^|]*\|`)

func alsoCharter(t *testing.T, auto string) (env, path string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := autoRowRe.ReplaceAllString(string(raw), "| auto_actions | "+auto+" |")
	if !strings.Contains(text, "| auto_actions | "+auto+" |") {
		t.Fatal("the fixture charter has no auto_actions row")
	}
	env = t.TempDir()
	path = filepath.Join(env, "CHARTER.md")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return env, path
}

func TestAlsoListIsTheAllowedList(t *testing.T) {
	if len(AlsoList) != len(AlsoAllowed) {
		t.Fatalf("AlsoList has %d names, AlsoAllowed %d", len(AlsoList), len(AlsoAllowed))
	}
	for _, a := range AlsoList {
		if !AlsoAllowed[a.ID] || a.What == "" {
			t.Errorf("%q is listed but not allowed, or says nothing", a.ID)
		}
	}
	// "updates" names only allowed names, and none that switches anything off.
	for _, u := range Updates {
		if !AlsoAllowed[u] || u == "smb1-off" || u == "guest-off" {
			t.Errorf("%q in Updates", u)
		}
	}
}

func TestSetAutoAlso(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	also := func(path string) string {
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(c.Rules.AutoAlso, ",")
	}

	// The owner's own row decides whether whitehat acts alone at all.
	_, path := alsoCharter(t, "approve")
	before, _ := os.ReadFile(path)
	if err := SetAutoAlso(path, []string{"program-updates"}, "a test", "", now); err == nil || !strings.Contains(err.Error(), "auto_actions") {
		t.Errorf("a name was added while auto_actions says approve: %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("a refused change wrote to the charter")
	}

	env, path := alsoCharter(t, "safe")
	before, _ = os.ReadFile(path)
	for _, bad := range []string{"uac-on", "isolate", "program-updates | x", "safe"} {
		if err := SetAutoAlso(path, []string{bad}, "a test", "", now); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("a refused name wrote to the charter")
	}
	if err := SetAutoAlso(path, []string{"windows-updates", "program-updates", "program-updates"}, "a test", "", now); err != nil {
		t.Fatal(err)
	}
	if got := also(path); got != "program-updates,windows-updates" {
		t.Errorf("names: %q", got)
	}
	// Only the one row differs, and auto_actions is as the owner wrote it.
	after, _ := os.ReadFile(path)
	if strings.Replace(string(after), "| auto_actions_also | program-updates, windows-updates |\n", "", 1) != string(before) &&
		strings.Replace(string(after), "| auto_actions_also | program-updates, windows-updates |\r\n", "", 1) != string(before) {
		t.Errorf("more than one row changed")
	}
	if err := SetAutoAlso(path, nil, "a test", "", now); err != nil || also(path) != "" {
		t.Errorf("taking all away: %v, %q", err, also(path))
	}
	if log, _ := os.ReadFile(filepath.Join(env, ChangesLog)); strings.Count(string(log), "\n") != 2 || !strings.Contains(string(log), "auto_actions_also: none -> program-updates, windows-updates (the owner, from a test)") {
		t.Errorf("log: %q", log)
	}

	// A charter with names here whose owner's row does not say safe is no
	// charter whitehat reads, so no section of a page is left unable to clear
	// its names while the other's stay.
	if err := SetAutoAlso(path, []string{"guest-off"}, "a test", "", now); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(autoRowRe.ReplaceAllString(string(raw), "| auto_actions | approve |")), 0o600)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "auto_actions_also") {
		t.Errorf("names while auto_actions says approve: %v", err)
	}
}

// On a sealed charter the row is written only with the seal's passphrase, and
// the charter is sealed again with the change in it.
// The row self_update is written whatever auto_actions says, and on a sealed
// charter only with the passphrase, which seals it again.
func TestSetSelfUpdate(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, acts := range []string{"none", "approve", "safe"} {
		env, path := alsoCharter(t, acts)
		before, _ := os.ReadFile(path)
		if SetSelfUpdate(path, "always", "a test", "", now) == nil {
			t.Error("an unknown value was taken")
		}
		if after, _ := os.ReadFile(path); string(after) != string(before) {
			t.Error("a refused value wrote to the charter")
		}
		if err := SetSelfUpdate(path, "alone", "a test", "", now); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil || c.Rules.SelfUpdate != "alone" || c.Rules.AutoActions != acts {
			t.Fatalf("%v %+v", err, c)
		}
		after, _ := os.ReadFile(path)
		if strings.Count(string(after), "\n| self_update | alone |") != 1 {
			t.Errorf("the row: %s", after)
		}
		if log, _ := os.ReadFile(filepath.Join(env, ChangesLog)); !strings.Contains(string(log), "self_update: off -> alone (the owner, from a test)") {
			t.Errorf("log: %q", log)
		}
		const pass = "a long enough passphrase"
		if _, err := seal.Make(env, pass, false, now); err != nil {
			t.Fatal(err)
		}
		if err := SetSelfUpdate(path, "off", "a test", "", now); err != ErrNeedsPassphrase {
			t.Errorf("sealed, no passphrase: %v", err)
		}
		if err := SetSelfUpdate(path, "off", "a test", "not the passphrase", now); err != seal.ErrPassphrase {
			t.Errorf("sealed, another passphrase: %v", err)
		}
		if c, _ := Load(path); c.Rules.SelfUpdate != "alone" || !c.Seal.Intact() {
			t.Errorf("a refused change: %+v", c.Seal)
		}
		if err := SetSelfUpdate(path, "off", "a test", pass, now); err != nil {
			t.Fatal(err)
		}
		if c, err := Load(path); err != nil || c.Rules.SelfUpdate != "off" || !c.Seal.Intact() || c.FromSeal {
			t.Errorf("after the change: %v %+v", err, c)
		}
	}
}

func TestSetAutoAlsoSealed(t *testing.T) {
	seal.PinDir = t.TempDir()
	t.Cleanup(func() { seal.PinDir = "" })
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	env, path := alsoCharter(t, "safe")
	const pass = "correct horse battery"
	if _, err := seal.Make(env, pass, false, now); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if err := SetAutoAlso(path, []string{"linux-updates"}, "a test", "", now); err != ErrNeedsPassphrase {
		t.Errorf("without a passphrase: %v", err)
	}
	if err := SetAutoAlso(path, []string{"linux-updates"}, "a test", "not the passphrase", now); err != seal.ErrPassphrase {
		t.Errorf("with a wrong passphrase: %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) || !seal.Check(env).Intact() {
		t.Fatal("a refused change touched the charter or the seal")
	}
	if err := SetAutoAlso(path, []string{"linux-updates"}, "a test", pass, now); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil || !c.Seal.Intact() || c.FromSeal || strings.Join(c.Rules.AutoAlso, ",") != "linux-updates" {
		t.Fatalf("after the owner's change: %v, seal %+v, from seal %v, also %v", err, c.Seal, c.FromSeal, c.Rules.AutoAlso)
	}
	// A broken seal is the owner's to mend first: nothing is written over it.
	changed := strings.Replace(string(before), "| auto_actions | safe |", "| auto_actions | safe |\n| remote_fixes | ssh |", 1)
	os.WriteFile(path, []byte(changed), 0o600)
	if err := SetAutoAlso(path, []string{"guest-off"}, "a test", pass, now); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Errorf("a broken seal was sealed over: %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != changed {
		t.Error("a refused change wrote to the charter")
	}
}
