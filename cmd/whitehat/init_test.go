package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/testutil"
)

// A new environment must be a valid charter before its owner edits anything.
func TestStarterCharterIsValidAsWritten(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	for goos, want := range map[string]string{"windows": "windows", "linux": "linux", "darwin": "macos"} {
		text, host := starterCharter(charterTemplate, "My-PC", goos, now)
		c, err := charter.Parse(text)
		if err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
		if host != "my-pc" || len(c.Hosts) != 1 || c.Hosts[0].Name != "my-pc" || c.Hosts[0].OS != want {
			t.Errorf("%s: host %q, hosts %+v", goos, host, c.Hosts)
		}
		if strings.Contains(text, "server1 |") || !strings.Contains(text, "updated: 2026-12-05") {
			t.Errorf("%s: the example host or the date placeholder is still there", goos)
		}
		// Fix this works on a new charter, and nothing acts unasked.
		if c.Rules.AutoActions != "approve" || len(c.Rules.AutoAlso) > 0 {
			t.Errorf("%s: a new charter says auto_actions %q, also %v", goos, c.Rules.AutoActions, c.Rules.AutoAlso)
		}
		if on, decided := charter.RecommendedOn(c.Rules); on || decided {
			t.Errorf("%s: a new charter has decided about the safe things", goos)
		}
	}
	// The longest name a charter takes.
	long := strings.Repeat("a", 55) + "-bbbbbbb"
	text, host := starterCharter(charterTemplate, long, "darwin", now)
	if c, err := charter.Parse(text); err != nil || host != long || len(c.Hosts) != 1 || c.Hosts[0].Name != long {
		t.Errorf("a long name: %q, %v", host, err)
	}
	// A name or a system that cannot stand in a charter: the example stays, and it is still valid.
	for _, tc := range [][2]string{{"bad name", "windows"}, {"pc", "plan9"}, {"", "linux"}} {
		text, host := starterCharter(charterTemplate, tc[0], tc[1], now)
		if _, err := charter.Parse(text); err != nil || host != "" || !strings.Contains(text, "| server1 |") {
			t.Errorf("%q on %s: host %q, err %v", tc[0], tc[1], host, err)
		}
	}
}

// init fills an empty CHARTER.md and never touches one that has anything in it.
func TestInitFillsAnEmptyCharterOnly(t *testing.T) {
	env := t.TempDir()
	p := filepath.Join(env, "CHARTER.md")
	if err := os.WriteFile(p, []byte("\r\n  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := charter.Load(p); err == nil || !strings.Contains(err.Error(), "whitehat init") {
		t.Fatalf("an empty charter: %v", err)
	}
	if err := cmdInit([]string{"-env", env}); err != nil {
		t.Fatal(err)
	}
	if _, err := charter.Load(p); err != nil {
		t.Fatalf("after init: %v", err)
	}
	before, _ := os.ReadFile(p)
	if err := cmdInit([]string{"-env", env}); err == nil {
		t.Fatal("init wrote over a charter that was not empty")
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Fatal("the charter was changed")
	}
}

// A file that was never a charter is told how to become one.
func TestNotACharterPointsToInit(t *testing.T) {
	_, err := charter.Parse("# my notes\n")
	if err == nil || !strings.Contains(err.Error(), "whitehat init -env") {
		t.Fatalf("%v", err)
	}
	// A real charter with one mistake gets its mistake and no such hint.
	text, _ := starterCharter(charterTemplate, "pc", "linux", time.Now())
	_, err = charter.Parse(strings.Replace(text, "| auto_actions | approve |", "| auto_actions | maybe |", 1))
	if err == nil || strings.Contains(err.Error(), "whitehat init") {
		t.Fatalf("%v", err)
	}
}

// The example charter in the README is one whitehat accepts.
func TestReadmeExampleCharterIsValid(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(testutil.Root(), "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)<!-- example charter -->\\s*```markdown\\r?\\n(.*?)```").FindSubmatch(b)
	if m == nil {
		t.Fatal("the README has no example charter")
	}
	c, err := charter.Parse(string(m[1]))
	if err != nil || len(c.Hosts) != 2 {
		t.Fatalf("%v", err)
	}
}
