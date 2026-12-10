package remediate

import (
	"context"
	"strings"
	"testing"
)

// The listing winget printed on two real hosts, and three more shapes: a
// version written "< 1.2", a Source column, and a row whose identifier is
// not one. Columns that are full leave one space before the next, so a row
// must be read from the right.
const wingetListing = `@(
'   - \ | /',
'Name                       Id                   Version       Available',
'----------------------------------------------------------------------------',
'Android SDK Platform-Tools Google.PlatformTools 37.0.3        37.0.4',
'Logitech G HUB             Logitech.GHUB        2026.6.981214 2026.8.1032159',
'WindowsAppRuntime.1.5 Microsoft.WindowsAppRuntime.1.5 1.5.8   1.5.9',
'Some Tool                  Maker.SomeTool       < 2.0         2.1.0',
'OpenSSH                    Microsoft.OpenSSH.Preview 9.5.0    10.4.0      winget',
'Odd Row                    nodotid              1.0           1.1',
'5 upgrades available.',
'2 package(s) have version numbers that cannot be determined. Use --include-unknown to see all results.'
)`

func wingetScript(t *testing.T, s string) string {
	t.Helper()
	call := "@(& $w upgrade --source winget --disable-interactivity --accept-source-agreements 2>$null)"
	if !strings.HasPrefix(s, winget) || !strings.Contains(s, call) {
		t.Fatal("the program-updates commands are not built as this test expects")
	}
	return "$w = 'winget.exe'; if ($false) { } " + strings.Replace(strings.TrimPrefix(s, winget), call, wingetListing, 1)
}

func TestWingetListingReadFromTheRight(t *testing.T) {
	var c Control
	for _, k := range Controls {
		if k.ID == "program-updates" {
			c = k
		}
	}
	out, err := Local(context.Background(), wingetScript(t, c.Check), "")
	if err != nil {
		t.Fatalf("check: %v %s", err, out)
	}
	if got := strings.TrimSpace(out); got != "bad:6 programs have a newer version: Android SDK Platform-Tools; Logitech G HUB; WindowsAppRuntime.1.5" {
		t.Errorf("check said %q", got)
	}

	// The fix passes each identifier to winget, never a version or a word of
	// the summary, and leaves out what an SSH session runs on.
	fix := strings.Replace(wingetScript(t, c.Fix),
		"& $w upgrade --id $id --exact --source winget --silent --disable-interactivity --accept-source-agreements 2>$null | Out-Null", "'ID:' + $id", 1)
	if fix == wingetScript(t, c.Fix) {
		t.Fatal("the fix does not call winget as this test expects")
	}
	out, err = Local(context.Background(), "$env:SSH_CONNECTION = '1 2 3 4'; "+fix, "")
	if err != nil {
		t.Fatalf("fix: %v %s", err, out)
	}
	var ids []string
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ID:"); ok {
			ids = append(ids, v)
		}
	}
	if got := strings.Join(ids, " "); got != "Google.PlatformTools Logitech.GHUB Microsoft.WindowsAppRuntime.1.5 Maker.SomeTool" {
		t.Errorf("identifiers passed to winget: %q", got)
	}
	if !strings.Contains(out, "left:Microsoft.OpenSSH.Preview") {
		t.Errorf("OpenSSH was not left alone over SSH: %s", out)
	}
}
