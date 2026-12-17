package ui

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/seal"
)

// The switch for whitehat's own updates writes the one row self_update,
// whatever auto_actions says, and on a sealed charter only with the
// passphrase. It says when nothing on this computer would act on it.
func TestSelfUpdateSwitch(t *testing.T) {
	seal.PinDir = t.TempDir()
	t.Cleanup(func() { seal.PinDir = "" })
	env := t.TempDir()
	path := filepath.Join(env, "CHARTER.md")
	const text = "---\nenvironment: home\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| pc1 | windows | high |\n" +
		"## Rules\n| rule | value |\n|---|---|\n| auto_actions | none |\n"
	os.WriteFile(path, []byte(text), 0o640)
	rule := func() string {
		c, err := charter.Load(path)
		if err != nil || c.Rules.AutoActions != "none" {
			t.Fatalf("%v %+v", err, c)
		}
		return c.Rules.SelfUpdate
	}
	hourly, cannot := false, ""
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	s := &Server{Env: env, Data: t.TempDir(), Token: "tok", Host: host, Now: func() time.Time { return now },
		Upkeep: func(context.Context) (string, bool, error) { return cannot, hourly, nil }}
	noSignin(s)
	jar := map[string]string{}
	has := func(page string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(page, w) {
				t.Errorf("the page does not say %q", w)
			}
		}
	}
	_, page, _ := ask(s, jar, "GET", "/settings", nil)
	has(page, "up to date is <span class=\"off\">off", "/settings/itself/on")
	if strings.Contains(page, "/settings/itself/off") {
		t.Error("what is off can be switched off")
	}
	_, page, _ = ask(s, jar, "POST", "/settings/itself/on", nil)
	if rule() != "alone" {
		t.Fatalf("on: %s", rule())
	}
	has(page, "up to date is <span class=\"on\">on", "Start with this computer", "/settings/itself/off")
	hourly, now = true, now.Add(2*time.Minute)
	if _, page, _ = ask(s, jar, "GET", "/settings", nil); strings.Contains(page, "here it does not yet") {
		t.Error("the hourly task is there, and the page says it is not")
	}
	cannot, now = "this is a build of your own", now.Add(time.Hour)
	_, page, _ = ask(s, jar, "GET", "/settings", nil)
	has(page, "cannot do this here: this is a build of your own")
	if ask(s, jar, "POST", "/settings/itself/off", nil); rule() != "off" {
		t.Fatalf("off: %s", rule())
	}

	// follow: kept where there is somebody to follow, and else made alone.
	put := func(hosts string) {
		t.Helper()
		os.WriteFile(path, []byte(strings.Replace(text, "| pc1 | windows | high |\n", "| pc1 | windows | high |\n"+hosts, 1)+"| self_update | follow |\n"), 0o640)
		_, page, _ = ask(s, jar, "GET", "/settings", nil)
	}
	put("")
	has(page, "would wait for good", "/settings/itself/on")
	if ask(s, jar, "POST", "/settings/itself/on", nil); rule() != "alone" {
		t.Errorf("follow with nobody to follow: %s", rule())
	}
	put("| pc2 | linux | high |\n")
	if strings.Contains(page, "would wait for good") || !strings.Contains(page, "once another computer of your charter") {
		t.Error("follow with another computer is not said as it is")
	}
	if ask(s, jar, "POST", "/settings/itself/on", nil); rule() != "follow" {
		t.Errorf("follow with another computer: %s", rule())
	}

	const pass = "correct horse battery"
	if _, err := seal.Make(env, pass, false, now); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{"", "not the passphrase"} {
		if _, page, _ := ask(s, jar, "POST", "/settings/itself/off", url.Values{"seal": {wrong}}); rule() != "follow" || !strings.Contains(page, "msg failed") || !seal.Check(env).Intact() {
			t.Fatalf("saved with the passphrase %q", wrong)
		}
	}
	if _, page, _ := ask(s, jar, "POST", "/settings/itself/off", url.Values{"seal": {pass}}); rule() != "off" || !seal.Check(env).Intact() || strings.Contains(page, pass) {
		t.Fatalf("with the passphrase: %s", rule())
	}
}
