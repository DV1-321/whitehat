package remediate

import (
	"context"
	"errors"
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
		"task-disable":    `\BingWallpaper_DailyCheck_S-1-5-21-754098600-1332504806-4074240998-1003`,
		"startup-disable": `HKEY_USERS\S-1-5-21-754098600-1332504806-4074240998-1003\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|BingWallpaperDaemon`,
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

	// No fix removes, uninstalls or kills.
	for _, k := range Kinds {
		for _, c := range []string{k.Check, k.Fix, k.Undo("Auto")} {
			for _, word := range []string{"Remove-", "Uninstall", "Stop-Process", "taskkill", "del ", "Invoke-Expression", "DownloadString"} {
				if strings.Contains(c, word) {
					t.Errorf("%s contains %q", k.ID, word)
				}
			}
		}
		if strings.Contains(k.Check, "Set-") || strings.Contains(k.Check, "Disable-") || strings.Contains(k.Check, "New-Item") {
			t.Errorf("the check of %s changes something", k.ID)
		}
	}
}

func TestSSH(t *testing.T) {
	for _, good := range []string{"user@100.64.0.1", "a.b@host-1.lan"} {
		if !ValidDest(good) {
			t.Errorf("%q refused", good)
		}
	}
	for _, bad := range []string{"", "host", "-oProxyCommand=calc@h", "u@h; calc", "u@h x", "u@@h", "u@-h"} {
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
