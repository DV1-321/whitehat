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
	// Asking winget again afterwards (see wingetOpen) gets no answer here.
	if !strings.Contains(fix, wingetAgain) {
		t.Fatal("the fix does not ask winget again as this test expects")
	}
	fix = strings.Replace(fix, wingetAgain, "@()", 1)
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

// After the updates the fix asks winget again, and names the programs that
// are still waiting and open now: those with a running program in the
// folder they are installed in. Run with winget's answers, the running
// programs and Windows' list of installed programs all given here.
func TestWingetNamesOpenPrograms(t *testing.T) {
	c := control(t, "program-updates")
	const upgrade = "& $w upgrade --id $id --exact --source winget --silent --disable-interactivity --accept-source-agreements 2>$null | Out-Null"
	// Still waiting afterwards: three of the five that were tried.
	const again = `@(
'Name                       Id                   Version       Available',
'----------------------------------------------------------------------------',
'Logitech G HUB             Logitech.GHUB        2026.6.981214 2026.8.1032159',
'WindowsAppRuntime.1.5 Microsoft.WindowsAppRuntime.1.5 1.5.8   1.5.9',
'Some Tool                  Maker.SomeTool       < 2.0         2.1.0',
'3 upgrades available.'
)`
	// Running: Some Tool, from its own folder; a program of another maker
	// under Program Files; and Platform-Tools, which was updated.
	const running = `@('C:\Apps\Some Tool\bin\tool.exe', ([Environment]::GetFolderPath('ProgramFiles') + '\Other Maker\other.exe'), 'C:\Apps\Platform\adb.exe')`
	// Installed, as Windows lists it. G HUB names Program Files itself as
	// its folder, which says nothing about what runs there.
	const installed = `@([pscustomobject]@{ DisplayName = 'Some Tool'; InstallLocation = '"C:\Apps\Some Tool\"' }, ` +
		`[pscustomobject]@{ DisplayName = 'Some Longer Tool Name (64-bit)'; InstallLocation = 'C:\Apps\Some Tool' }, ` +
		`[pscustomobject]@{ DisplayName = 'Logitech G HUB'; InstallLocation = [Environment]::GetFolderPath('ProgramFiles') }, ` +
		`[pscustomobject]@{ DisplayName = 'Android SDK Platform-Tools'; InstallLocation = 'C:\Apps\Platform' })`
	script := func(listing, runs string) string {
		s := "$w = 'winget.exe'; if ($false) { } " + strings.Replace(strings.TrimPrefix(c.Fix, winget), "@(& $w upgrade --source winget --disable-interactivity --accept-source-agreements 2>$null)", listing, 1)
		for old, repl := range map[string]string{upgrade: "$null", wingetAgain: again, openRun: runs, openUn: installed} {
			if !strings.Contains(s, old) {
				t.Fatalf("the fix is not built as this test expects: no %q", old)
			}
			s = strings.Replace(s, old, repl, 1)
		}
		return s
	}
	out, err := Local(context.Background(), script(wingetListing, running), "")
	if err != nil {
		t.Fatalf("fix: %v %s", err, out)
	}
	if got := lastLine(out); got != "open:Some Tool" {
		t.Errorf("the fix said %q", got)
	}
	// Over SSH, the line about what is left alone stays the last one.
	out, err = Local(context.Background(), "$env:SSH_CONNECTION = '1 2 3 4'; "+script(wingetListing, running), "")
	if err != nil {
		t.Fatalf("fix over SSH: %v %s", err, out)
	}
	if got := strings.ReplaceAll(strings.TrimSpace(out), "\r", ""); !strings.HasPrefix(got, "open:Some Tool\nleft:Microsoft.OpenSSH.Preview (") || strings.Join(openNow(out), "|") != "Some Tool" {
		t.Errorf("the fix over SSH said %q", got)
	}
	// A name winget cut short is found by how it begins.
	cut := strings.Replace(wingetListing, "'Some Tool                  Maker.SomeTool ", "'Some Longer Tool Na\u2026        Maker.SomeTool ", 1)
	if cut == wingetListing {
		t.Fatal("the listing is not as this test expects")
	}
	out, err = Local(context.Background(), script(cut, running), "")
	if err != nil {
		t.Fatalf("fix: %v %s", err, out)
	}
	if got := lastLine(out); got != "open:Some Longer Tool Na" {
		t.Errorf("with a name cut short the fix said %q", got)
	}
	// Nothing of it open: no line, and the fix says nothing.
	out, err = Local(context.Background(), script(wingetListing, `@('C:\Apps\Platform\adb.exe')`), "")
	if err != nil || strings.TrimSpace(out) != "" {
		t.Errorf("nothing open: %v %q", err, out)
	}
}

// The parts that read this computer run here as they are, and only read:
// the running programs of a person's session, and Windows' list of
// installed programs.
func TestOpenProgramsReadHere(t *testing.T) {
	out, err := Local(context.Background(), "$run = "+openRun+"; $un = "+openUn+"; 'run:' + ($run.Count -ge 0) + ' un:' + ($un.Count -ge 0) + ' text:' + (@($run | Where-Object { $_ -isnot [string] }).Count -eq 0)", "")
	if err != nil || lastLine(out) != "run:True un:True text:True" {
		t.Errorf("%v %q", err, out)
	}
}
