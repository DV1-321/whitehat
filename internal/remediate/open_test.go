package remediate

import (
	"context"
	"strings"
	"testing"
	"time"
)

// What the fix says about open programs is read from its own line, wherever
// it stands, and never from anything else.
func TestOpenNow(t *testing.T) {
	for said, want := range map[string]string{
		"": "",
		"left:A.B (this connection runs on it)\n": "",
		"open:Windows Terminal\n":                 "Windows Terminal",
		"noise\r\nopen:Windows Terminal; Some Tool\r\nleft:A.B (this connection runs on it)\r\n": "Windows Terminal|Some Tool",
		"open: ; ;\n":          "",
		"it is open: no\n":     "",
		"open:A;B;C;D;E;F;G\n": "A|B|C|D|E",
		"open:" + strings.Repeat("x", 81) + "; Fine\n": "Fine",
	} {
		if got := strings.Join(openNow(said), "|"); got != want {
			t.Errorf("openNow(%q) = %q, want %q", said, got, want)
		}
	}
	for _, c := range []struct {
		names []string
		alone bool
		want  string
	}{
		{[]string{"Windows Terminal"}, false, "Windows Terminal is open: close it and press Fix again"},
		{[]string{"Windows Terminal", "Some Tool"}, false, "Windows Terminal and Some Tool are open: close them and press Fix again"},
		{[]string{"A", "B", "C"}, false, "A, B and C are open: close them and press Fix again"},
		{[]string{"Windows Terminal"}, true, "Windows Terminal is open: close it, and whitehat updates it at its next try"},
		{[]string{"A", "B"}, true, "A and B are open: close them, and whitehat updates them at its next try"},
	} {
		if got := openWords(c.names, c.alone); got != c.want {
			t.Errorf("openWords(%q, %v) = %q, want %q", c.names, c.alone, got, c.want)
		}
	}
}

// When the updater installs nothing and the fix found the program open, the
// result names it and says what to do, in place of the general sentence.
func TestStuckNamesTheOpenProgram(t *testing.T) {
	// The real case: one program, open, for days.
	r := heldRun(t, "bad:1 program has a newer version: Windows Terminal", "bad:1 program has a newer version: Windows Terminal", "open:Windows Terminal\n")
	if want := "1 program has a newer version: Windows Terminal; the updater ran and installed none of them; Windows Terminal is open: close it and press Fix again"; r.State != "stuck" || r.Detail != want {
		t.Errorf("one open: %s %q", r.State, r.Detail)
	}
	// Some open, others waiting for another reason: both are said.
	r = heldRun(t, "bad:3 programs have a newer version: A; B; C", "bad:3 programs have a newer version: A; B; C", "open:A; C\n")
	if want := "3 programs have a newer version: A; B; C; the updater ran and installed none of them; A and C are open: close them and press Fix again; each of the others needs a person (a question it asks, a package held back)"; r.State != "stuck" || r.Detail != want {
		t.Errorf("two of three open: %s %q", r.State, r.Detail)
	}
	// With programs left alone on purpose as well, both lines are read.
	r = heldRun(t, "bad:2 programs have a newer version: OpenSSH; Windows Terminal", "bad:2 programs have a newer version: OpenSSH; Windows Terminal",
		"open:Windows Terminal\nleft:Microsoft.OpenSSH.Preview (this connection runs on it)\n")
	if r.State != "stuck" || strings.Contains(r.Detail, "needs a person") ||
		!strings.HasSuffix(r.Detail, "; Windows Terminal is open: close it and press Fix again; left alone: Microsoft.OpenSSH.Preview (this connection runs on it)") {
		t.Errorf("open and left alone: %s %q", r.State, r.Detail)
	}
	// Some were installed: "fixed", and the open one is still named.
	r = heldRun(t, "bad:4 programs have a newer version: A; B; C", "bad:1 program has a newer version: Windows Terminal", "open:Windows Terminal\n")
	if want := "was: 4 programs have a newer version: A; B; C; what is left needs a person: 1 program has a newer version: Windows Terminal; Windows Terminal is open: close it and press Fix again"; r.State != "fixed" || r.Detail != want {
		t.Errorf("fewer left: %s %q", r.State, r.Detail)
	}
	// Nothing could be told: the general sentence stands.
	r = heldRun(t, "bad:1 program has a newer version: Windows Terminal", "bad:1 program has a newer version: Windows Terminal", "")
	if !strings.HasSuffix(r.Detail, "; the updater ran and installed none of them, so each needs a person (a program that is open, a question it asks, a package held back)") || r.State != "stuck" {
		t.Errorf("nothing told: %s %q", r.State, r.Detail)
	}
	// Everything was installed: no word about open programs.
	r = heldRun(t, "bad:1 program has a newer version: Windows Terminal", "ok", "open:Windows Terminal\n")
	if r.State != "fixed" || strings.Contains(r.Detail, "open") {
		t.Errorf("all installed: %s %q", r.State, r.Detail)
	}
	// Only what the fix left alone on purpose is waiting: still "held".
	r = heldRun(t, "bad:1 program has a newer version: OpenSSH", "bad:1 program has a newer version: OpenSSH", "left:Microsoft.OpenSSH.Preview (this connection runs on it)\n")
	if r.State != Held {
		t.Errorf("held: %s %q", r.State, r.Detail)
	}
}

// A run nobody asked for has no button: whitehat says it tries again itself.
func TestStuckAloneNamesTheOpenProgram(t *testing.T) {
	c := control(t, "program-updates")
	run := func(_ context.Context, command, _ string) (string, error) {
		switch command {
		case c.Check:
			return "bad:1 program has a newer version: Windows Terminal", nil
		case c.Fix:
			return "open:Windows Terminal\n", nil
		}
		return "ok", nil
	}
	opt := Options{LogDir: t.TempDir(), Mode: ModeAlone, Where: "here", Alone: true, Now: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC), Also: []string{c.ID}}
	for _, r := range Apply(context.Background(), run, opt) {
		if r.ID == c.ID && (r.State != "stuck" || !strings.HasSuffix(r.Detail, "; Windows Terminal is open: close it, and whitehat updates it at its next try")) {
			t.Errorf("alone: %s %q", r.State, r.Detail)
		}
	}
}

// The fix looks only, and only at what it could not update: it asks winget
// again, reads the running programs and Windows' list of installed ones,
// and writes its line before the one that says what it left alone.
func TestProgramUpdatesLooksForOpenPrograms(t *testing.T) {
	c := control(t, "program-updates")
	for _, want := range []string{"$tried += $r", wingetAgain, openRun, openUn, "'open:' + ", "$_.SessionId -ne 0", "-OperationTimeoutSec 30", "Select-Object -First 10",
		"Get-AppxPackage -AllUsers -Name $r.i", "[Environment]::GetFolderPath('Windows')", "catch { }"} {
		if !strings.Contains(c.Fix, want) {
			t.Errorf("the fix lacks %q", want)
		}
	}
	if i, j := strings.Index(c.Fix, "'open:' + "), strings.Index(c.Fix, "'left:' + "); i < 0 || j < i {
		t.Error("the line about open programs does not come before the one about what is left alone")
	}
	if strings.Contains(c.Check, "open:") || strings.Contains(c.Check, "Win32_Process") {
		t.Error("the check looks for open programs")
	}
	// Nothing in it stops, closes or changes anything.
	for _, not := range []string{"Stop-Process", "taskkill", ".Kill(", "Set-ItemProperty", "Remove-Item", "New-Item", "Remove-AppxPackage", "Out-File", "Set-Content"} {
		if strings.Contains(wingetOpen, not) {
			t.Errorf("looking for open programs uses %q", not)
		}
	}
}
