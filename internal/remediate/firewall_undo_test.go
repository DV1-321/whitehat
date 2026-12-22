package remediate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Undo of the firewall protections puts back only what was so before
// whitehat's fix, as the log keeps it; without that, it changes nothing.
func TestFirewallUndoGetsWhatWas(t *testing.T) {
	dir := t.TempDir()
	var gotCmd, gotTarget string
	run := func(_ context.Context, command, target string) (string, error) {
		gotCmd, gotTarget = command, target
		return "", nil
	}
	opt := Options{LogDir: dir, Now: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
	log := func(detail string) {
		os.WriteFile(filepath.Join(dir, LogName), []byte(`{"at":"2026-12-02T10:00:00Z","control":"firewall-on","action":"fix","outcome":"fixed","detail":"`+detail+`","mode":"asked"}`+"\n"), 0o640)
	}

	log("was: off for Public, Private; whitehat had already switched this back on at 2026-12-01 12:00 UTC, so something keeps switching it off")
	if err := Undo(context.Background(), run, "firewall-on", opt); err != nil {
		t.Fatal(err)
	}
	if gotTarget != "off for Public, Private" || !strings.Contains(gotCmd, "-Enabled False") || strings.Contains(gotCmd, "-All") {
		t.Fatalf("undo ran %q with %q", gotCmd, gotTarget)
	}

	gotCmd = ""
	log("fixed long ago, by an older whitehat")
	if err := Undo(context.Background(), run, "firewall-on", opt); err == nil || gotCmd != "" {
		t.Fatalf("with no word of how it was, undo ran %q (%v)", gotCmd, err)
	}
	for _, id := range []string{"firewall-on", "firewall-inbound"} {
		for _, c := range Controls {
			if c.ID == id && (!c.UndoWas || !strings.Contains(c.Undo, "-Name $p") || !strings.Contains(c.Check, "skip:another firewall")) {
				t.Errorf("%s: undo %q, check %q", id, c.Undo, c.Check)
			}
		}
	}
}
