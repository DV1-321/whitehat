package remediate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// npmStub is a stand-in for npm.cmd: "outdated" prints the listing named by
// NPMSTUB_LIST and exits 1 as npm does when something is out of date, "view"
// prints the versions of one range, and "install" only writes down what it
// was asked for.
const npmStub = "@echo off\r\n" +
	"if \"%1\"==\"outdated\" goto outdated\r\n" +
	"if \"%1\"==\"view\" goto view\r\n" +
	"if \"%1\"==\"install\" goto install\r\n" +
	"exit /b 2\r\n" +
	":outdated\r\n" +
	"type \"%~dp0%NPMSTUB_LIST%\"\r\n" +
	"exit /b 1\r\n" +
	":view\r\n" +
	"if \"%2\"==\"big@1.x\" type \"%~dp0view-big.json\"\r\n" +
	"if \"%2\"==\"zero@0.3.x\" type \"%~dp0view-zero.json\"\r\n" +
	"exit /b 0\r\n" +
	":install\r\n" +
	">>\"%~dp0installs.txt\" echo %*\r\n" +
	"exit /b 0\r\n"

// The npm updater installs, for each program, the newest version within the
// major version it has (as npm's caret reads it), never one older than what
// is there and never a new major version, and leaves the new majors to the
// person. It runs npm as the account only.
func TestNpmWithinMajor(t *testing.T) {
	adm, err := Local(context.Background(), isAdmin+"$adm", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(adm) == "True" {
		t.Skip("this test runs elevated, and the npm updater refuses that")
	}
	dir := t.TempDir()
	files := map[string]string{
		"npm.cmd": npmStub,
		"list.json": `{
  "small": {"current": "1.2.3", "wanted": "1.4.0", "latest": "1.4.0"},
  "big": {"current": "1.0.0", "wanted": "2.1.0", "latest": "2.1.0"},
  "zero": {"current": "0.3.1", "wanted": "0.4.0", "latest": "0.4.0"},
  "tiny": {"current": "0.0.3", "wanted": "0.0.4", "latest": "0.0.4"},
  "@scope/pkg": {"current": "3.0.0", "wanted": "3.0.1", "latest": "3.0.1"},
  "down": {"current": "5.0.0", "wanted": "4.0.0", "latest": "4.0.0"},
  "bad name; calc": {"current": "1.0.0", "wanted": "1.0.1", "latest": "1.0.1"},
  "odd": {"current": "1.0.0", "wanted": "1.0.1", "latest": "1.0.1; calc"}
}`,
		"majors.json":    `{"big": {"current": "1.10.2", "wanted": "2.1.0", "latest": "2.1.0"}}`,
		"view-big.json":  `["1.0.0", "1.1.0", "1.10.2", "1.9.9", "1.11.0-rc.1"]`,
		"view-zero.json": `"0.3.5"`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NPMSTUB_LIST", "list.json")
	c := control(t, "npm-updates")

	out, err := Local(context.Background(), c.Check, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := lastLine(out), "bad:5 programs have a newer version: small 1.4.0; big 2.1.0 (a new major version); zero 0.4.0 (a new major version)"; got != want {
		t.Errorf("check:\n got %q\nwant %q", got, want)
	}

	out, err = Local(context.Background(), c.Fix, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := lastLine(out), "left:big 2.1.0; zero 0.4.0; tiny 0.0.4 (a new major version can change how a program works; whitehat leaves it to you)"; got != want {
		t.Errorf("fix:\n got %q\nwant %q", got, want)
	}
	b, err := os.ReadFile(filepath.Join(dir, "installs.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		got = append(got, strings.TrimSpace(l))
	}
	want := []string{"install -g small@1.4.0 --no-fund --no-audit", "install -g big@1.10.2 --no-fund --no-audit",
		"install -g zero@0.3.5 --no-fund --no-audit", "install -g @scope/pkg@3.0.1 --no-fund --no-audit"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("installed:\n got %q\nwant %q", got, want)
	}

	// Only a new major version left: nothing is installed, and the person is
	// told.
	os.Remove(filepath.Join(dir, "installs.txt"))
	t.Setenv("NPMSTUB_LIST", "majors.json")
	out, err = Local(context.Background(), c.Fix, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := lastLine(out); !strings.HasPrefix(got, "stuck:only new major versions are left (big 2.1.0)") {
		t.Errorf("majors only: %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "installs.txt")); err == nil {
		t.Error("majors only: something was installed")
	}
}
