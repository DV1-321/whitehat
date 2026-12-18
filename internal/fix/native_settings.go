package fix

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/winps"
)

// Opening one of the system's own settings pages, on this computer's screen,
// where the choice is the person's to make: where the backups go, where the
// BitLocker recovery key is kept. whitehat changes nothing there itself, and
// the finding stays until the next inventory shows the change
// (Finding.FixesPartial).

// settingsTargetRe is the pages the fix opens.
var settingsTargetRe = regexp.MustCompile(`^(backup|BitLocker)$`)

// settingsCommand is the program, and its arguments, that opens the page on a
// system; "" when that system has no such page whitehat knows of. Every value
// is a constant: the target only chooses among them.
func settingsCommand(target, goos string) (string, []string) {
	switch goos + "/" + target {
	case "windows/backup":
		if sys := winps.System32(); sys != "" {
			return filepath.Join(sys, "rundll32.exe"), []string{"url.dll,FileProtocolHandler", "ms-settings:backup"}
		}
	case "windows/BitLocker":
		if sys := winps.System32(); sys != "" {
			return filepath.Join(sys, "control.exe"), []string{"/name", "Microsoft.BitLockerDriveEncryption"}
		}
	case "darwin/backup":
		return "/usr/bin/open", []string{"x-apple.systempreferences:com.apple.Time-Machine-Settings.extension"}
	}
	return "", nil
}

// openPage starts the program that shows the page; tests put their own here.
var openPage = func(ctx context.Context, prog string, args []string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, prog, args...).Run()
}

func init() {
	Natives = append(Natives, Native{
		ID:      "open-settings",
		Title:   "Open this computer's %s settings for you",
		Does:    "It opens the page of the system's own settings where you make this choice, on this computer's screen. whitehat changes nothing there itself: what to back up, and where to keep a key, is yours to choose. The finding goes once the next inventory shows the change.",
		Valid:   settingsTargetRe,
		Minutes: 1,
		AsYou:   true,
		OS:      []string{"windows", "darwin"},
		First:   "it opens a settings page for you to choose in, so it waits for your press of Fix this on the finding",
		Allowed: func(string, *charter.Charter) string { return "" },
		Check: func(_ context.Context, _ string, _ *charter.Charter, target string) (string, string) {
			if prog, _ := settingsCommand(target, runtime.GOOS); prog == "" {
				return "skip", "this system has no " + target + " settings page whitehat knows of; follow the steps under \"What to do\""
			}
			return "bad", "the " + target + " settings are there for you to open"
		},
		Fix: func(ctx context.Context, _ string, _ *charter.Charter, target string, _ time.Time) (string, string, error) {
			prog, args := settingsCommand(target, runtime.GOOS)
			if prog == "" {
				return "", "", errors.New("this system has no " + target + " settings page whitehat knows of")
			}
			if err := openPage(ctx, prog, args); err != nil {
				return "", "", fmt.Errorf("the %s settings could not be opened: %w", target, err)
			}
			return "", "opened on this computer's screen; the choice there is yours", nil
		},
		// Nothing was changed, so there is nothing to put back.
		Undo: func(context.Context, string, string, string, time.Time) error { return nil },
	})
}
