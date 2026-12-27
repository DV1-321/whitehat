package remediate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// machine is a pretend computer: state says what each control's check answers.
type machine struct {
	state map[string]string // control ID -> ok, bad:..., skip:...
	ran   []string
	stuck map[string]bool // fixes that run but change nothing
}

func (m *machine) run(_ context.Context, command, _ string) (string, error) {
	for _, c := range Controls {
		switch command {
		case c.Check:
			if m.state[c.ID] == "boom" {
				return "", errors.New("access denied")
			}
			return "noise\n" + m.state[c.ID] + "\n", nil
		case c.Fix:
			m.ran = append(m.ran, "fix "+c.ID)
			if !m.stuck[c.ID] {
				m.state[c.ID] = "ok"
			}
			return "", nil
		case c.Undo:
			m.ran = append(m.ran, "undo "+c.ID)
			return "", nil
		}
	}
	return "", errors.New("a command that is not in the catalogue was run: " + command)
}

func states(rs []Result) map[string]string {
	m := map[string]string{}
	for _, r := range rs {
		m[r.ID] = r.State
	}
	return m
}

func TestRemediate(t *testing.T) {
	ctx := context.Background()
	m := &machine{stuck: map[string]bool{"guest-off": true}, state: map[string]string{
		"firewall-on": "bad:off for Public", "firewall-inbound": "ok", "defender-realtime": "skip:another antivirus is active",
		"defender-signatures": "boom", "smb1-off": "bad:enabled", "guest-off": "bad:enabled", "uac-on": "bad:off", "uac-prompt": "ok",
		"env-acl": "bad:these can also change it: Everyone",
	}}
	// Checking changes nothing.
	got := states(Check(ctx, m.run, "E"))
	if len(m.ran) != 0 || got["firewall-on"] != "bad" || got["defender-realtime"] != "skip" || got["defender-signatures"] != "error" {
		t.Fatalf("check: %v ran=%v", got, m.ran)
	}
	if states(Check(ctx, m.run, ""))["env-acl"] != "skip" {
		t.Error("env-acl needs a folder")
	}

	dir := t.TempDir()
	opt := Options{Target: "E", LogDir: dir, Mode: "asked", Now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	rs := Apply(ctx, m.run, opt)
	got = states(rs)
	for id, want := range map[string]string{
		"firewall-on": "fixed", "firewall-inbound": "ok", "defender-realtime": "skip", "defender-signatures": "error",
		"smb1-off": "fixed", "guest-off": "failed", // the fix ran but the check still says bad
		"uac-on": "fixed", "env-acl": "bad", // manual: left alone unless named
	} {
		if got[id] != want {
			t.Errorf("%s: %s, want %s", id, got[id], want)
		}
	}
	if strings.Join(m.ran, ",") != "fix firewall-on,fix smb1-off,fix guest-off,fix uac-on" {
		t.Errorf("ran %v", m.ran)
	}
	for _, r := range rs {
		if r.ID == "uac-on" && !strings.Contains(r.Detail, "after a restart") {
			t.Errorf("uac-on: %s", r.Detail)
		}
	}
	log, _ := os.ReadFile(filepath.Join(dir, LogName))
	if strings.Count(string(log), "\n") != 4 || !strings.Contains(string(log), `"control":"smb1-off","action":"fix","outcome":"fixed"`) {
		t.Errorf("log:\n%s", log)
	}

	// A named manual control is applied; nothing else is touched.
	m.ran = nil
	only := opt
	only.Only = []string{"env-acl"}
	if got := states(Apply(ctx, m.run, only)); got["env-acl"] != "fixed" || strings.Join(m.ran, ",") != "fix env-acl" {
		t.Errorf("only env-acl: %v ran=%v", got, m.ran)
	}

	// Undo: only what whitehat fixed, and never a protection it will not switch off.
	if err := Undo(ctx, m.run, "smb1-off", opt); err != nil || m.ran[len(m.ran)-1] != "undo smb1-off" {
		t.Errorf("undo smb1-off: %v %v", err, m.ran)
	}
	if err := Undo(ctx, m.run, "smb1-off", opt); err == nil {
		t.Error("a second undo has nothing to undo")
	}
	for _, id := range []string{"defender-realtime", "uac-prompt", "nonsense"} {
		if err := Undo(ctx, m.run, id, opt); err == nil {
			t.Errorf("undo %s should be refused", id)
		}
	}
}

// The catalogue must stay a list of switch-it-back-on fixes.
func TestCatalogue(t *testing.T) {
	destructive := regexp.MustCompile(`(?i)\b(Remove-|Stop-Process|Stop-Service|Uninstall|Format-|Clear-|del |rmdir|Invoke-Expression|iex|Invoke-WebRequest|DownloadString|Start-Process|New-LocalUser|Set-LocalUser|net user|Remove-NetFirewallRule|New-NetFirewallRule)`)
	seen := map[string]bool{}
	for _, c := range Controls {
		if seen[c.ID] || c.ID == "" || c.Title == "" || c.Why == "" || c.Ref == "" || c.Check == "" || c.Fix == "" {
			t.Errorf("control %q is incomplete or repeated", c.ID)
		}
		seen[c.ID] = true
		for _, cmd := range []string{c.Check, c.Fix, c.FixPart, c.Undo} {
			// One exception, by its whole text: the read of Windows' list of
			// installed programs, whose registry key is named "Uninstall"
			// (see wingetOpen). It is looked at by itself below.
			cmd = strings.ReplaceAll(cmd, openUn, "")
			if m := destructive.FindString(cmd); m != "" {
				t.Errorf("%s uses %q", c.ID, m)
			}
		}
		if strings.Contains(c.Check, "Set-") || strings.Contains(c.Check, "icacls") {
			t.Errorf("%s: the check must not change anything", c.ID)
		}
	}
	// The exception is one read of three registry keys and nothing else:
	// without the keys' names nothing of the list above is in it, and it
	// calls nothing but Get-ItemProperty and Where-Object.
	rest := openUn
	for _, key := range []string{`'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'`, `'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'`, `'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'`} {
		if !strings.Contains(rest, key) {
			t.Errorf("the list of installed programs is not read from %s", key)
		}
		rest = strings.Replace(rest, key, "KEY", 1)
	}
	if m := destructive.FindString(rest); m != "" || rest != `@(Get-ItemProperty -Path KEY, KEY, KEY -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.InstallLocation })` {
		t.Errorf("the read of the list of installed programs is %q (%q)", rest, m)
	}
}

// A link planted where the log goes is not written through.
func TestLogDoesNotFollowAPlantedLink(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	victim := filepath.Join(elsewhere, "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, LogName)); err != nil {
		t.Skip("cannot make a symbolic link here:", err)
	}
	LogCommand(dir, time.Now(), "box", "model:test", "Get-Date", "", "ran", "")
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Fatalf("the log was written through the link: %q", b)
	}
}
