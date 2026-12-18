package fix

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"whitehat/internal/assess"
)

func TestOpenSettingsFix(t *testing.T) {
	var opened []string
	old := openPage
	t.Cleanup(func() { openPage = old })
	openPage = func(_ context.Context, prog string, args []string) error {
		opened = append(opened, filepath.Base(prog)+" "+strings.Join(args, " "))
		return nil
	}
	f := assess.Finding{Key: "backup/here/none", Host: "here", Severity: "medium", Title: "no backup", FixesPartial: true,
		Fixes: []assess.Fix{{Kind: "open-settings", Target: "backup"}}}
	env := environment(t, "| auto_actions | approve |\n", f)
	p, err := For(env, f.Key, "here")
	if err != nil || p.Blocked != "" || !p.AsYou || !p.RunsAnywhere() || !p.AsksFirst() || p.Steps[0].Title != "Open this computer's backup settings for you" {
		t.Fatalf("plan: %v %+v", err, p)
	}
	res, err := p.Apply(context.Background(), Options{LogDir: env, Now: now})
	if prog, _ := settingsCommand("backup", runtime.GOOS); prog != "" {
		if err != nil || len(res) != 1 || res[0].State != "fixed" || len(opened) != 1 {
			t.Fatalf("apply: %v %+v %v", err, res, opened)
		}
	} else if len(opened) != 0 || res[0].State != "skip" {
		t.Errorf("no page on %s: %+v %v", runtime.GOOS, res, opened)
	}

	// Only fixed commands, chosen by the target.
	for _, c := range []struct{ target, goos, want string }{
		{"backup", "darwin", "x-apple.systempreferences:com.apple.Time-Machine-Settings.extension"},
		{"BitLocker", "darwin", ""},
		{"backup", "linux", ""},
	} {
		prog, args := settingsCommand(c.target, c.goos)
		if got := strings.Join(args, " "); (c.want == "") != (prog == "") || got != c.want {
			t.Errorf("%s on %s: %q %q", c.target, c.goos, prog, got)
		}
	}
	if runtime.GOOS == "windows" {
		if prog, args := settingsCommand("BitLocker", "windows"); !strings.EqualFold(filepath.Base(prog), "control.exe") || args[1] != "Microsoft.BitLockerDriveEncryption" {
			t.Errorf("BitLocker: %q %v", prog, args)
		}
	}
	for _, bad := range []string{"Backup", "bitlocker", "backup;x", "", "ms-settings:backup"} {
		if settingsTargetRe.MatchString(bad) {
			t.Errorf("%q passes", bad)
		}
	}
}
