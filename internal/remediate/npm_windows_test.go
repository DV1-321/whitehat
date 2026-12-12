package remediate

import (
	"context"
	"os"
	"os/exec"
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
	"if \"%1\"==\"config\" goto config\r\n" +
	"exit /b 2\r\n" +
	":outdated\r\n" +
	"type \"%~dp0%NPMSTUB_LIST%\"\r\n" +
	"exit /b 1\r\n" +
	":config\r\n" +
	"if \"%3\"==\"@corp:registry\" (echo undefined) else (echo https://registry.npmjs.org/)\r\n" +
	"exit /b 0\r\n" +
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

	// npm failing is a failure to look, never "up to date"; a program that is
	// merely named "error" is a program.
	os.WriteFile(filepath.Join(dir, "failed.json"), []byte(`{"error": {"code": "E401", "summary": "Unable to authenticate", "detail": ""}}`), 0o600)
	os.WriteFile(filepath.Join(dir, "nothing.json"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, "named.json"), []byte(`{"error": {"current": "1.0.0", "wanted": "1.0.1", "latest": "1.0.1"}}`), 0o600)
	for list, want := range map[string]string{"failed.json": "E401 Unable to authenticate", "nothing.json": "listed nothing"} {
		t.Setenv("NPMSTUB_LIST", list)
		if out, err := Local(context.Background(), c.Check, ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %q, %v", list, lastLine(out), err)
		}
	}
	t.Setenv("NPMSTUB_LIST", "named.json")
	if out, err := Local(context.Background(), c.Check, ""); err != nil || lastLine(out) != "bad:1 program has a newer version: error 1.0.1" {
		t.Errorf("a program named error: %q, %v", lastLine(out), err)
	}

	// A program that did not come from npm's registry is left as it is: a
	// link to a folder of the person's own, and, by npm's own record, one
	// from git or from another registry.
	os.Remove(filepath.Join(dir, "installs.txt"))
	nm := filepath.Join(dir, "node_modules")
	for _, d := range []string{"work", `node_modules\gitpkg`, `node_modules\regpkg`, `node_modules\@corp\tool`} {
		os.MkdirAll(filepath.Join(dir, d), 0o755)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(nm, "linked"), filepath.Join(dir, "work")).CombinedOutput(); err != nil {
		t.Fatalf("a link: %v %s", err, out)
	}
	os.WriteFile(filepath.Join(nm, ".package-lock.json"), []byte(`{"lockfileVersion": 3, "packages": {
  "node_modules/gitpkg": {"version": "1.0.0", "resolved": "git+ssh://git@example.com/x/gitpkg.git#abc"},
  "node_modules/regpkg": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/regpkg/-/regpkg-1.0.0.tgz"},
  "node_modules/@corp/tool": {"version": "1.0.0", "resolved": "https://npm.corp.example/@corp/tool/-/tool-1.0.0.tgz"}}}`), 0o600)
	at := func(name string) string { return strings.ReplaceAll(filepath.Join(nm, name), `\`, `\\`) }
	os.WriteFile(filepath.Join(dir, "origins.json"), []byte(`{
  "linked": {"current": "1.0.0", "wanted": "1.0.1", "latest": "1.0.1", "location": "`+at("linked")+`"},
  "gitpkg": {"current": "1.0.0", "wanted": "1.0.1", "latest": "1.0.1", "location": "`+at("gitpkg")+`"},
  "regpkg": {"current": "1.0.0", "wanted": "1.0.1", "latest": "1.0.1", "location": "`+at("regpkg")+`"},
  "@corp/tool": {"current": "1.0.0", "wanted": "1.0.1", "latest": "1.0.1", "location": "`+at(`@corp\tool`)+`"}
}`), 0o600)
	t.Setenv("NPMSTUB_LIST", "origins.json")
	if out, err := Local(context.Background(), c.Check, ""); err != nil || lastLine(out) != "bad:1 program has a newer version: regpkg 1.0.1" {
		t.Errorf("origins, check: %q, %v", lastLine(out), err)
	}
	out, err = Local(context.Background(), c.Fix, "")
	if err != nil || !strings.HasPrefix(lastLine(out), "left:linked, gitpkg, @corp/tool (installed from a folder of your own") {
		t.Errorf("origins, fix: %q, %v", lastLine(out), err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "installs.txt")); strings.TrimSpace(string(b)) != "install -g regpkg@1.0.1 --no-fund --no-audit" {
		t.Errorf("origins, installed: %q", b)
	}
}
