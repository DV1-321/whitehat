package ui

import (
	"html/template"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/remediate"
	"whitehat/internal/seal"
	"whitehat/internal/testutil"
)

// The tick boxes of "What whitehat does alone" write the one row
// auto_actions_also, only with names of the fixed list, only while the
// owner's row says safe, and on a sealed charter only with the passphrase.
func TestAloneBoxes(t *testing.T) {
	seal.PinDir = t.TempDir()
	t.Cleanup(func() { seal.PinDir = "" })
	env := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	autoRow := regexp.MustCompile(`(?m)^\| auto_actions \|[^|]*\|`)
	charterPath := filepath.Join(env, "CHARTER.md")
	write := func(auto string) {
		os.WriteFile(charterPath, []byte(autoRow.ReplaceAllString(string(raw), "| auto_actions | "+auto+" |")), 0o640)
	}
	also := func() string {
		c, err := charter.Load(charterPath)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(c.Rules.AutoAlso, ",")
	}
	s := &Server{Env: env, Data: t.TempDir(), Token: "tok", Host: host}
	noSignin(s)
	jar := map[string]string{}

	write("approve")
	if _, page, _ := ask(s, jar, "POST", "/settings/alone/set", url.Values{"also": {"program-updates"}}); also() != "" || !strings.Contains(page, "msg failed") {
		t.Fatal("a tick was saved while auto_actions says approve")
	}
	if _, page, _ := ask(s, jar, "GET", "/settings", nil); !strings.Contains(page, "a tick here cannot be saved") || strings.Contains(page, `value="program-updates" checked`) {
		t.Error("the page must say why a tick cannot be saved")
	}
	// Not sealed yet: the page says the order, with the command for this folder.
	if _, page, _ := ask(s, jar, "GET", "/settings", nil); !strings.Contains(page, "Do it in this order") || !strings.Contains(page, "whitehat seal -env "+template.HTMLEscapeString(env)) {
		t.Error("an unsealed charter must be told: select first, then seal")
	}

	write("safe")
	for _, bad := range []url.Values{
		{"also": {"uac-on"}},
		{"also": {"program-updates", "isolate"}},
		{"also": {"a", "b", "c", "d", "e", "f", "g"}},
	} {
		if _, page, _ := ask(s, jar, "POST", "/settings/alone/set", bad); also() != "" || !strings.Contains(page, "msg failed") {
			t.Fatalf("%v was saved", bad)
		}
	}
	_, page, _ := ask(s, jar, "POST", "/settings/alone/set", url.Values{"also": {"guest-off", "smb1-off"}})
	if also() != "guest-off,smb1-off" || !strings.Contains(page, `value="guest-off" checked`) || !strings.Contains(page, `value="smb1-off" checked`) {
		t.Fatalf("two ticks: %q", also())
	}
	// An updater of this computer's system has its box in "Updates"; ticking
	// it there keeps the other section's ticks.
	upd := ""
	for _, u := range charter.Updates {
		if remediate.ForThisSystem(u) {
			upd = u
			break
		}
	}
	want := []string{"smb1-off"}
	if upd == "" { // a Mac: whitehat runs no updater there yet
		if strings.Contains(page, "Manage all updates") || !strings.Contains(page, "does not install updates on this system yet") {
			t.Error("the page offers updates it cannot install")
		}
	} else {
		want = append(want, "guest-off", upd)
		sort.Strings(want)
		_, page, _ = ask(s, jar, "POST", "/settings/alone/set", url.Values{"part": {"updates"}, "also": {upd}})
		if also() != strings.Join(want, ",") || !strings.Contains(page, `value="`+upd+`" checked`) {
			t.Fatalf("an updater of this system (%q): %q", upd, also())
		}
		want = []string{"smb1-off", upd}
		sort.Strings(want)
	}
	// Unticking takes it back.
	if ask(s, jar, "POST", "/settings/alone/set", url.Values{"part": {"other"}, "also": {"smb1-off"}}); also() != strings.Join(want, ",") {
		t.Errorf("unticking one: %q", also())
	}
	if ask(s, jar, "POST", "/settings/alone/set", nil); also() != "" {
		t.Errorf("unticking all: %q", also())
	}

	// Sealed: the page asks for the passphrase and seals again with it.
	const pass = "correct horse battery"
	if _, err := seal.Make(env, pass, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, page, _ := ask(s, jar, "GET", "/settings", nil); !strings.Contains(page, `name="seal"`) {
		t.Error("a sealed charter must show the passphrase field")
	}
	if _, page, _ := ask(s, jar, "GET", "/settings", nil); strings.Contains(page, "Do it in this order") {
		t.Error("a sealed charter is past the first steps")
	}
	for _, wrong := range []string{"", "not the passphrase"} {
		if _, page, _ := ask(s, jar, "POST", "/settings/alone/set", url.Values{"also": {"guest-off"}, "seal": {wrong}}); also() != "" || !strings.Contains(page, "msg failed") || !seal.Check(env).Intact() {
			t.Fatalf("saved with the passphrase %q", wrong)
		}
	}
	_, page, _ = ask(s, jar, "POST", "/settings/alone/set", url.Values{"also": {"guest-off"}, "seal": {pass}})
	if also() != "guest-off" || !seal.Check(env).Intact() || !strings.Contains(page, "sealed again") || strings.Contains(page, pass) {
		t.Fatalf("with the passphrase: %q, seal intact %v", also(), seal.Check(env).Intact())
	}
}

// The choices of how much whitehat does write the rows of charter.OwnRules
// the owner changed, and nothing else; "Take care of the safe things" ticks
// the recommended ones; on a sealed charter only with the passphrase.
func TestOwnChoices(t *testing.T) {
	seal.PinDir = t.TempDir()
	t.Cleanup(func() { seal.PinDir = "" })
	env := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	charterPath := filepath.Join(env, "CHARTER.md")
	os.WriteFile(charterPath, raw, 0o640)
	rules := func() charter.Rules {
		c, err := charter.Load(charterPath)
		if err != nil {
			t.Fatal(err)
		}
		return c.Rules
	}
	s := &Server{Env: env, Data: t.TempDir(), Token: "tok", Host: host}
	noSignin(s)
	jar := map[string]string{}

	// A fresh charter only reports; the page says so and offers the choice.
	_, page, _ := ask(s, jar, "GET", "/settings", nil)
	if !strings.Contains(page, `value="none" checked`) || !strings.Contains(page, "Take care of the safe things") || !strings.Contains(page, `value="live_drill"`) {
		t.Fatal("the choices are not on the page")
	}

	// Fix what I press: one row.
	before, _ := os.ReadFile(charterPath)
	if _, page, _ = ask(s, jar, "POST", "/settings/own/set", url.Values{"acts": {"approve"}}); rules().AutoActions != "approve" || strings.Contains(page, "msg failed") {
		t.Fatalf("approve: %q", rules().AutoActions)
	}
	after, _ := os.ReadFile(charterPath)
	if strings.Replace(string(after), "| auto_actions | approve |", "| auto_actions | none |", 1) != string(before) {
		t.Error("more than the one row changed")
	}

	// A row that is not one of them is not taken from the form.
	ask(s, jar, "POST", "/settings/own/set", url.Values{"acts": {"approve"}, "rule": {"remote_fixes", "emergency_isolation"}})
	if r := rules(); r.RemoteFixes == "alone" || r.EmergencyIsolation == "auto" || r.Raw["remote_fixes"] != "" {
		t.Errorf("a row outside the list: %+v", r.Raw)
	}

	// Take care of the safe things.
	if _, page, _ = ask(s, jar, "POST", "/settings/own/recommended", url.Values{"acts": {"approve"}}); strings.Contains(page, "msg failed") {
		t.Fatalf("recommended: %s", page)
	}
	r := rules()
	if on, _ := charter.RecommendedOn(r); !on || r.FindingFixes == "alone" || r.AutoActions != "safe" {
		t.Errorf("recommended: %+v", r.Raw)
	}
	if _, page, _ = ask(s, jar, "GET", "/settings", nil); strings.Contains(page, `formaction="/settings/own/recommended"`) {
		t.Error("the button stays once everything it does is done")
	}

	// Back to Fix this only: what needs acting alone goes too.
	ask(s, jar, "POST", "/settings/own/set", url.Values{"acts": {"safe"}, "rule": {"self_repair", "live_drill", "containment", "unused_ports", "finding_fixes"}})
	if rules().FindingFixes != "alone" {
		t.Fatal("finding_fixes was not ticked")
	}
	ask(s, jar, "POST", "/settings/own/set", url.Values{"acts": {"approve"}, "rule": {"self_repair", "live_drill", "containment", "unused_ports", "finding_fixes"}})
	if r := rules(); r.AutoActions != "approve" || r.FindingFixes != "off" || r.SelfRepair != "alone" {
		t.Errorf("approve again: %+v", r.Raw)
	}

	// Sealed: only with the passphrase, and sealed again.
	const pass = "correct horse battery"
	if _, err := seal.Make(env, pass, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{"", "not the passphrase"} {
		if _, page, _ := ask(s, jar, "POST", "/settings/own/set", url.Values{"acts": {"none"}, "seal": {wrong}}); rules().AutoActions != "approve" || !strings.Contains(page, "msg failed") || !seal.Check(env).Intact() {
			t.Fatalf("saved with the passphrase %q", wrong)
		}
	}
	_, page, _ = ask(s, jar, "POST", "/settings/own/set", url.Values{"acts": {"none"}, "rule": {"self_repair"}, "seal": {pass}})
	if r := rules(); r.AutoActions != "none" || r.LiveDrill != "off" || !seal.Check(env).Intact() || strings.Contains(page, pass) {
		t.Errorf("sealed: %+v, intact %v", r.Raw, seal.Check(env).Intact())
	}
}
