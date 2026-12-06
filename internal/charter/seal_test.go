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

// A charter changed after it was sealed is ignored: Load returns the charter
// as it was sealed. When the sealed copy is gone too, every rule that allows
// a change reads as its most careful value.
func TestLoadKeepsToTheSealedCharter(t *testing.T) {
	env := t.TempDir()
	seal.PinDir = t.TempDir()
	t.Cleanup(func() { seal.PinDir = "" })
	raw, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	set := func(text, value string) string {
		return regexp.MustCompile(`(?m)^\| auto_actions \|[^|]*\|`).ReplaceAllString(text, "| auto_actions | "+value+" |")
	}
	path := filepath.Join(env, "CHARTER.md")
	write := func(text string) {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	owners := set(string(raw), "approve")
	if !strings.Contains(owners, "| auto_actions | approve |") {
		t.Fatal("the fixture charter has no auto_actions row")
	}
	write(owners)
	const pass = "correct horse battery"
	if _, err := seal.Make(env, pass, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil || !c.Seal.Intact() || c.FromSeal || c.Rules.AutoActions != "approve" {
		t.Fatalf("sealed and unchanged: %v, seal %+v, from seal %v, auto_actions %q", err, c.Seal, c.FromSeal, c.Rules.AutoActions)
	}
	// The two opt-in switches are not under the seal: the owner's press writes
	// them without the passphrase, and the seal still holds.
	on := c.Rules.Notifications != "urgent"
	if err := SetNotifications(path, on, "a test", time.Now()); err != nil {
		t.Fatalf("a switch on a sealed charter: %v", err)
	}
	c, err = Load(path)
	if err != nil || !c.Seal.Intact() || !c.Seal.Switched || c.FromSeal || (c.Rules.Notifications == "urgent") != on {
		t.Fatalf("after a switch: %v, seal %+v, from seal %v, notifications %q", err, c.Seal, c.FromSeal, c.Rules.Notifications)
	}
	// Any other row still needs the passphrase.
	if err := SetAutoAlso(path, []string{"guest-off", "smb1-off", "linux-updates"}, "a test", "", time.Now()); err != ErrNeedsPassphrase {
		t.Errorf("another row without the passphrase: %v", err)
	}

	// Somebody widens what whitehat may do, and removes a host.
	write(set(owners, "safe"))
	c, err = Load(path)
	if err != nil || !c.Seal.Tripped() || !c.FromSeal || c.Rules.AutoActions != "approve" {
		t.Fatalf("changed after sealing: %v, tripped %v, from seal %v, auto_actions %q", err, c.Seal.Tripped(), c.FromSeal, c.Rules.AutoActions)
	}
	// Somebody switches it off instead: that is ignored as well.
	write(set(owners, "none"))
	if c, _ := Load(path); c.Rules.AutoActions != "approve" {
		t.Errorf("a change that switches whitehat off was followed: %q", c.Rules.AutoActions)
	}
	// A changed sealed copy is not the owner's word either: nothing may change.
	write(set(owners, "safe"))
	os.WriteFile(filepath.Join(env, "agent", seal.CopyName), []byte(set(owners, "safe")), 0o600)
	c, err = Load(path)
	if err != nil || c.FromSeal || c.Rules.AutoActions != "none" || c.Rules.EmergencyIsolation != "off" || c.Rules.RemoteFixes != "off" {
		t.Fatalf("without a sealed copy: %v, from seal %v, rules %+v", err, c.FromSeal, c.Rules)
	}
	// The owner seals the charter as it is now, and it rules again.
	if _, err := seal.Make(env, pass, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if c, _ := Load(path); !c.Seal.Intact() || c.Rules.AutoActions != "safe" {
		t.Errorf("after sealing again: seal %+v, auto_actions %q", c.Seal, c.Rules.AutoActions)
	}
}
