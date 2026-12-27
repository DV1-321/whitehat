package remediate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// thing is a pretend computer with one named service, task or startup entry.
type thing struct {
	kind   Kind
	name   string
	answer string // what the check prints
	ran    []string
	seen   []string // every target a command was given
}

func (m *thing) run(_ context.Context, command, target string) (string, error) {
	m.seen = append(m.seen, target)
	switch {
	case target != m.name:
		return "skip:there is no such thing on this computer\n", nil
	case command == m.kind.Check:
		return m.answer + "\n", nil
	case command == m.kind.Fix:
		m.ran = append(m.ran, "fix")
		m.answer = "ok"
		return "was:Auto\n", nil
	case command == m.kind.Undo("Auto"):
		m.ran = append(m.ran, "undo")
		return "", nil
	}
	return "", errors.New("a command that is not compiled in was run: " + command)
}

func TestTargeted(t *testing.T) {
	ctx := context.Background()
	svc, _ := KindByID("service-disable")
	dir := t.TempDir()
	opt := Options{LogDir: dir, Mode: "asked", Now: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}

	m := &thing{kind: svc, name: "Odd Service", answer: `bad:start type Auto, runs C:\Users\x\AppData\Local\Temp\odd.exe`}
	if r := ApplyOne(ctx, m.run, "service-disable", "Odd Service", "box", opt); r.State != "fixed" || strings.Join(m.ran, ",") != "fix" {
		t.Fatalf("state %q detail %q ran %v", r.State, r.Detail, m.ran)
	}
	// The fix is logged with the earlier start type, and undo puts that back.
	if b, _ := os.ReadFile(dir + "/" + LogName); !strings.Contains(string(b), `"was":"Auto"`) || !strings.Contains(string(b), `"host":"box"`) {
		t.Errorf("log: %s", b)
	}
	if err := UndoOne(ctx, m.run, "service-disable", "Odd Service", "other-box", opt); err == nil {
		t.Error("a fix made on one host was undone on another")
	}
	if err := UndoOne(ctx, m.run, "service-disable", "Odd Service", "box", opt); err != nil || strings.Join(m.ran, ",") != "fix,undo" {
		t.Errorf("undo: %v, ran %v", err, m.ran)
	}
	if err := UndoOne(ctx, m.run, "service-disable", "Odd Service", "box", opt); err == nil {
		t.Error("the same fix was undone twice")
	}

	// The computer has the last word: a finding that names a service which
	// does not run from a loose folder changes nothing.
	m = &thing{kind: svc, name: "WinDefend", answer: "skip:it does not run from a temporary or per-user folder"}
	if r := ApplyOne(ctx, m.run, "service-disable", "WinDefend", "box", opt); r.State != "skip" || len(m.ran) != 0 {
		t.Errorf("a service the check would not touch: state %q ran %v", r.State, m.ran)
	}

	// A name that could be read as more than a name never reaches a command.
	for _, bad := range []string{"", "a'; Remove-Item C:\\ -Recurse; '", "x\ny", "$(calc)", "a`b", "a;b", "a|b", "a\"b", strings.Repeat("a", 101)} {
		m = &thing{kind: svc, name: bad, answer: "bad:x"}
		if r := ApplyOne(ctx, m.run, "service-disable", bad, "box", opt); r.State != "error" || len(m.seen) != 0 {
			t.Errorf("target %q: state %q, commands given %v", bad, r.State, m.seen)
		}
	}
	for kind, good := range map[string]string{
		"service-disable": "Malwarebytes Installer Service",
		"task-disable":    `\BingWallpaper_DailyCheck_S-1-5-21-1111111111-2222222222-3333333333-1001`,
		"startup-disable": `HKEY_USERS\S-1-5-21-1111111111-2222222222-3333333333-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|BingWallpaperDaemon`,
		"control":         "firewall-on",
		"signin-notice":   "default",
	} {
		if _, _, err := Describe(kind, good); err != nil {
			t.Errorf("%s %q: %v", kind, good, err)
		}
	}
	for kind, bad := range map[string]string{
		"startup-disable": `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services|x`,
		"task-disable":    `no-leading-backslash`,
		"control":         "env-acl", // works on a local folder, so not offered per finding
		"file-delete":     `C:\x`,
		"signin-notice":   "You have been hacked", // the wording is fixed, never taken from a finding
	} {
		if _, _, err := Describe(kind, bad); err == nil {
			t.Errorf("%s %q was accepted", kind, bad)
		}
	}

	// No fix removes, uninstalls or kills, but the one its owner asked to
	// replace an old Python in one press: that one runs only as the person,
	// and cannot be undone.
	for _, k := range Kinds {
		if k.ID == "python-line" {
			if !k.AsYou || k.Undo != nil || !strings.Contains(k.Fix, "if ($adm) { throw") {
				t.Errorf("python-line: as you %v, undo %v", k.AsYou, k.Undo != nil)
			}
		} else if k.ID == "node-line" {
			// An update: it removes nothing of the person's, and cannot be undone.
			if k.AsYou || k.Undo != nil || !k.Update {
				t.Errorf("node-line: as you %v, undo %v, update %v", k.AsYou, k.Undo != nil, k.Update)
			}
			for _, word := range []string{"Remove-", "Uninstall-", "/uninstall", "Stop-Process", "taskkill", "del ", "Invoke-Expression", "/x "} {
				if strings.Contains(k.Check+k.Fix, word) {
					t.Errorf("node-line contains %q", word)
				}
			}
		} else {
			if k.AsYou || k.Undo == nil {
				t.Errorf("%s: as you %v, undo %v", k.ID, k.AsYou, k.Undo != nil)
				continue
			}
			for _, c := range []string{k.Check, k.Fix, k.Undo("Auto")} {
				for _, word := range []string{"Remove-", "Uninstall", "Stop-Process", "taskkill", "del ", "Invoke-Expression", "DownloadString"} {
					if strings.Contains(c, word) {
						t.Errorf("%s contains %q", k.ID, word)
					}
				}
			}
		}
		for _, word := range []string{"Set-", "Disable-", "New-Item", "Remove-", "Start-Process", ".SetValue", " install ", "/uninstall"} {
			if strings.Contains(k.Check, word) {
				t.Errorf("the check of %s changes something: %q", k.ID, word)
			}
		}
	}
}

// The Node.js fix: a line of releases is the only target; the address it
// downloads from is fixed; and nothing is installed before the checksum and
// the signature were checked, from a folder only administrators can write to.
func TestNodeLine(t *testing.T) {
	for _, good := range []string{"24", "8"} {
		if _, _, err := Describe("node-line", good); err != nil {
			t.Errorf("%q refused: %v", good, err)
		}
	}
	for _, bad := range []string{"", "24.1", "v24", "24; calc", "../24", "123", "24.x/../../evil"} {
		if _, _, err := Describe("node-line", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	title, does, _ := Describe("node-line", "24")
	if title != "Update Node.js 24 with nodejs.org's own installer" || !strings.Contains(does, "signature of the OpenJS Foundation") {
		t.Errorf("%q: %s", title, does)
	}
	if Undoable("node-line", "24") || !Updates("node-line") || Updates("python-line") || Updates("control") || !strings.Contains(Lasting("node-line", "24"), "an update, once installed, stays") {
		t.Error("node-line is not an update that stays")
	}
	k, _ := KindByID("node-line")
	order := []string{"if (-not $adm) { throw", "'https://nodejs.org/dist/latest-v' + $n + '.x/'", "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", "$wc.DownloadFile(", "Get-FileHash -LiteralPath $msi -Algorithm SHA256", "Get-AuthenticodeSignature -LiteralPath $msi", "-ne 'Valid'", "msiexec.exe", "'now:Node.js '"}
	at := -1
	for _, s := range order {
		i := strings.Index(k.Fix, s)
		if i <= at {
			t.Fatalf("%q is missing or out of order in the fix", s)
		}
		at = i
	}
	if n := strings.Count(k.Check+k.Fix, "http"); n != 2 || strings.Contains(k.Fix, "http://") {
		t.Errorf("the commands name %d addresses, want nodejs.org's once each", n)
	}

	ctx := context.Background()
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	state := "bad:Node.js 24.22.3 is installed, and nodejs.org has 24.24.0\n"
	run := func(ctx context.Context, command, target string) (string, error) {
		switch command {
		case k.Check:
			return state, nil
		case k.Fix:
			if limit(ctx) != 15*time.Minute {
				t.Errorf("the fix may run for %v", limit(ctx))
			}
			state = "ok\n"
			return "now:Node.js 24.24.0 is installed\n", nil
		}
		t.Fatalf("unexpected command")
		return "", nil
	}
	r := ApplyOne(ctx, run, "node-line", "24", "box", Options{LogDir: dir, Mode: "asked", Now: now})
	if r.State != "fixed" || r.Detail != "was: Node.js 24.22.3 is installed, and nodejs.org has 24.24.0; now: Node.js 24.24.0 is installed" {
		t.Errorf("%s: %s", r.State, r.Detail)
	}
	if err := UndoOne(ctx, run, "node-line", "24", "box", Options{LogDir: dir, Now: now}); err == nil || !strings.Contains(err.Error(), "an update, once installed, stays") {
		t.Errorf("undo: %v", err)
	}
	// It installed something: that is not "the maker has nothing newer".
	if _, ok := Looked(dir, "box", "node-line", "24", now.Add(-time.Hour)); ok {
		t.Error("a fix that installed counts as a look that found nothing")
	}
	// The next look finds nothing newer, and says so for that host and line only.
	later := now.Add(time.Hour)
	if r = ApplyOne(ctx, run, "node-line", "24", "box", Options{LogDir: dir, Mode: "asked", Now: later}); r.State != "ok" {
		t.Errorf("second look: %s: %s", r.State, r.Detail)
	}
	if at, ok := Looked(dir, "box", "node-line", "24", now); !ok || !at.Equal(later) {
		t.Errorf("looked: %v %v", at, ok)
	}
	for _, miss := range [][2]string{{"other", "24"}, {"box", "22"}} {
		if _, ok := Looked(dir, miss[0], "node-line", miss[1], now); ok {
			t.Errorf("looked on %s for line %s", miss[0], miss[1])
		}
	}
	if _, ok := Looked(dir, "box", "node-line", "24", later); ok {
		t.Error("a look counts although it is not later than asked")
	}
}

// The Python fix: a line of releases is the only target, and its command
// installs the newer line before it removes the old one, never runs with
// administrator rights, and takes a Python only from where Windows and
// python.org's installer put it.
func TestPythonLine(t *testing.T) {
	for _, good := range []string{"3.12", "3.9"} {
		if _, _, err := Describe("python-line", good); err != nil {
			t.Errorf("%q refused: %v", good, err)
		}
	}
	for _, bad := range []string{"", "3", "2.7", "3.12.10", "3.12; calc", "../3.12", "3.123"} {
		if _, _, err := Describe("python-line", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	title, does, _ := Describe("python-line", "3.12")
	if title != "Install the newest Python and remove Python 3.12" || !strings.Contains(does, "cannot put the old Python back") {
		t.Errorf("%q: %s", title, does)
	}
	k, _ := KindByID("python-line")
	fix := k.Fix
	order := []string{"if ($adm) { throw", "if ($all.Count) { throw", "search --id 'Python.Python.3.'", "install --id ('Python.Python.' + $nl)", "--scope user", "sys.version.split()", "'/uninstall', '/quiet'", "'now:Python '"}
	at := -1
	for _, s := range order {
		i := strings.Index(fix, s)
		if i <= at {
			t.Fatalf("%q is missing or out of order in the fix", s)
		}
		at = i
	}
	if strings.Contains(fix, "--accept-package-agreements") || strings.Contains(fix, "Invoke-Expression") || strings.Contains(fix, "QuietUninstallString)\" -split") {
		t.Error("the fix accepts licence terms or runs a command line from the registry")
	}
	if !AsYou("python-line") || AsYou("service-disable") || AsYou("control") {
		t.Error("AsYou")
	}

	ctx := context.Background()
	dir := t.TempDir()
	var ran []string
	run := func(ctx context.Context, command, target string) (string, error) {
		if target != "3.12" {
			t.Errorf("target %q", target)
		}
		switch command {
		case k.Check:
			if limit(ctx) != 3*time.Minute {
				t.Errorf("the check may run for %v", limit(ctx))
			}
			if len(ran) == 0 {
				ran = append(ran, "check")
				return "bad:Python 3.12.10 (64-bit) is installed\n", nil
			}
			ran = append(ran, "check")
			return "ok\n", nil
		case k.Fix:
			if limit(ctx) != 20*time.Minute {
				t.Errorf("the fix may run for %v", limit(ctx))
			}
			ran = append(ran, "fix")
			return "now:Python 3.15.2 is installed in its place\n", nil
		}
		t.Fatalf("unexpected command")
		return "", nil
	}
	r := ApplyOne(ctx, run, "python-line", "3.12", "box", Options{LogDir: dir, Mode: "asked", Now: time.Now()})
	if r.State != "fixed" || r.Detail != "was: Python 3.12.10 (64-bit) is installed; now: Python 3.15.2 is installed in its place" || strings.Join(ran, ",") != "check,fix,check" {
		t.Errorf("%s: %s (%v)", r.State, r.Detail, ran)
	}
	if err := UndoOne(ctx, run, "python-line", "3.12", "box", Options{LogDir: dir, Now: time.Now()}); err == nil || !strings.Contains(err.Error(), "cannot undo") {
		t.Errorf("undo: %v", err)
	}

	// A thrown message reaches the person without PowerShell's position.
	failing := func(_ context.Context, command, _ string) (string, error) {
		if command == k.Check {
			return "bad:Python 3.12.10 (64-bit) is installed\n", nil
		}
		return "", fmt.Errorf("exit status 1: winget offers no Python newer than 3.12. Nothing was changed\r\nAt line:1 char:4021\r\n+ ... throw ('winget offers no Python newer than ' + $n")
	}
	r = ApplyOne(ctx, failing, "python-line", "3.12", "box", Options{LogDir: dir, Mode: "asked", Now: time.Now()})
	if r.State != "failed" || !strings.HasSuffix(r.Detail, "the fix failed: winget offers no Python newer than 3.12. Nothing was changed") {
		t.Errorf("%s: %q", r.State, r.Detail)
	}
}

func TestSSH(t *testing.T) {
	for _, good := range []string{"user@100.64.0.1", "a.b@host-1.lan", "user@2001:db8::1", "user@fd7a:115c:a1e0::1", "user@::1"} {
		if !ValidDest(good) {
			t.Errorf("%q refused", good)
		}
	}
	for _, bad := range []string{"", "host", "-oProxyCommand=calc@h", "u@h; calc", "u@h x", "u@@h", "u@-h", "u@[2001:db8::1]", "u@fe80::1%eth0", "u@2001:db8::1 x", "u@2001:db8:::1", "u@:", "-u@::1", "u@h@::1"} {
		if ValidDest(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := SSH("-oProxyCommand=calc")(context.Background(), "'ok'", ""); err == nil {
		t.Error("ssh was started with an option as its destination")
	}
}

// TestLiveChecks runs the read-only checks on this computer. It changes
// nothing. Set WHITEHAT_LIVE to "kind=target" to use it, for example
// WHITEHAT_LIVE=service-disable=Some Service.
func TestLiveChecks(t *testing.T) {
	kind, target, ok := strings.Cut(os.Getenv("WHITEHAT_LIVE"), "=")
	if !ok {
		t.Skip("WHITEHAT_LIVE is not set")
	}
	k, found := KindByID(kind)
	if !found || !k.Valid.MatchString(target) {
		t.Fatalf("no fix %q for %q", kind, target)
	}
	run := Local
	if dest := os.Getenv("WHITEHAT_LIVE_SSH"); dest != "" {
		run = SSH(dest)
	}
	r := check(context.Background(), run, Control{ID: kind, Check: k.Check}, target)
	t.Logf("%s %q: %s (%s)", kind, target, r.State, r.Detail)
	if r.State == "error" {
		t.Fail()
	}
}

// Undo of a startup entry switches on only what whitehat switched off.
func TestStartupUndoLeavesWhatWasOffAlready(t *testing.T) {
	k, ok := KindByID("startup-disable")
	if !ok {
		t.Fatal("no startup-disable")
	}
	if !strings.Contains(k.Fix, `'was:' + $(if ($off) { 'off' } else { 'on' })`) {
		t.Error("the fix does not say how the entry was before")
	}
	if got := k.Undo("off"); !strings.HasPrefix(got, "throw ") || strings.Contains(got, "Set-ItemProperty") {
		t.Errorf("undo of an entry that was off already would change it: %s", got)
	}
	for _, was := range []string{"on", ""} { // "": a fix an older whitehat made
		if got := k.Undo(was); !strings.Contains(got, "Set-ItemProperty") || !strings.Contains(got, "if (-not $cmd) { throw") {
			t.Errorf("undo (was %q) = %s", was, got)
		}
	}
}

// The task fix looks again at what the task runs before it disables it.
func TestTaskFixLooksAgain(t *testing.T) {
	k, _ := KindByID("task-disable")
	if !strings.Contains(k.Fix, "$x -notmatch "+loose) {
		t.Errorf("the fix disables without looking again: %s", k.Fix)
	}
}
