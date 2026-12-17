package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/relsign"
	"whitehat/internal/selfcheck"
)

const v = "1.2.3"

// release fills a folder as build.ps1 does and returns the list.
func release(t *testing.T, dir string) string {
	t.Helper()
	var list strings.Builder
	put := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&list, "%s  %s\n", sum(b), name)
	}
	for _, p := range targets {
		program := []byte("program for " + p[0] + " " + p[1])
		var z bytes.Buffer
		zw := zip.NewWriter(&z)
		name := "whitehat"
		if p[0] == "windows" {
			name += ".exe"
			put(selfcheck.SetupName(v), append([]byte("setup["), append(program, ']')...))
		}
		w, _ := zw.Create("whitehat-x/" + name)
		w.Write(program)
		zw.Create("whitehat-x/README.md")
		zw.Close()
		put(fmt.Sprintf("whitehat-%s-%s-%s.zip", v, p[0], p[1]), z.Bytes())
		fmt.Fprintf(&list, "%s  %s\n", sum(program), selfcheck.ExeName(p[0], p[1]))
	}
	fmt.Fprintf(&list, "%s  %s%s\n", strings.Repeat("a", 64), relsign.ImagePrefix, v)
	return list.String()
}

func TestCheckDist(t *testing.T) {
	dir := t.TempDir()
	list := release(t, dir)
	lines, err := checkDist(dir, v, []byte(list))
	if err != nil || len(lines) != 11 {
		t.Fatalf("a release as it should be: %v (%d lines)", err, len(lines))
	}
	exe := selfcheck.ExeName("linux", "amd64")
	for name, bad := range map[string]string{
		"another file's name on the list": list + strings.Repeat("b", 64) + "  extra.exe\n",
		"a line that is no hash":          list + "hello\n",
		"no image":                        strings.Split(list, strings.Repeat("a", 64))[0],
		"another program than the package holds": strings.Replace(list, sum([]byte("program for linux amd64"))+"  "+exe,
			strings.Repeat("c", 64)+"  "+exe, 1),
	} {
		if _, err := checkDist(dir, v, []byte(bad)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := checkDist(dir, "1.2.4", []byte(list)); err == nil {
		t.Error("the list was accepted for another version")
	}
	// What lies in the folder gets published, so nothing else may.
	for _, ok := range []string{listName, relsign.Name} {
		os.WriteFile(filepath.Join(dir, ok), []byte("x"), 0o644)
	}
	os.MkdirAll(filepath.Join(dir, "winget", "manifests"), 0o755)
	if _, err := checkDist(dir, v, []byte(list)); err != nil {
		t.Error(err)
	}
	extra := filepath.Join(dir, "whitehat-windows-amd64.exe")
	os.WriteFile(extra, []byte("program for windows amd64"), 0o644)
	if _, err := checkDist(dir, v, []byte(list)); err == nil || !strings.Contains(err.Error(), "no file of release") {
		t.Errorf("a file that is not part of the release: %v", err)
	}
	os.Remove(extra)
	if err := os.WriteFile(filepath.Join(dir, selfcheck.SetupName(v)), []byte("swapped"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := checkDist(dir, v, []byte(list)); err == nil {
		t.Error("a setup program that was swapped was accepted")
	}
}

// The key that signs has to be one the installed whitehats know.
func TestKnownBefore(t *testing.T) {
	pub := func(b byte) relsign.Key { return relsign.Key{Name: "k", Pub: bytes.Repeat([]byte{b}, 32)} }
	repo := map[string][]relsign.Key{"0.9.0": nil, "1.2.2": {pub(1), pub(2)}, "1.2.10": {pub(9)}}
	ask := func(args ...string) (string, error) {
		switch args[0] {
		case "tag":
			return "v0.9.0\nv1.2.2\nv1.2.10\nvery-old\n", nil
		case "ls-tree":
			out := "internal/relsign/keys/README.txt\n"
			for i := range repo[strings.TrimPrefix(args[2], "v")] {
				out += fmt.Sprintf("internal/relsign/keys/%d.pub\n", i)
			}
			return out, nil
		}
		v, file, _ := strings.Cut(strings.TrimPrefix(args[1], "v"), ":")
		var i int
		fmt.Sscanf(filepath.Base(file), "%d.pub", &i)
		return relsign.FormatKey(repo[v][i]), nil
	}
	for _, c := range []struct {
		version string
		key     byte
		last    string
		known   bool
	}{{"1.2.3", 2, "1.2.2", true}, {"1.2.3", 3, "1.2.2", false}, {"1.2.11", 1, "1.2.10", false}, {"1.0.0", 7, "0.9.0", true}, {"0.1.0", 7, "", true}} {
		last, known, err := knownBefore(c.version, pub(c.key), ask)
		if err != nil || last != c.last || known != c.known {
			t.Errorf("%s with key %d: %q %v %v", c.version, c.key, last, known, err)
		}
	}
	if _, _, err := knownBefore("1.2.3", pub(1), func(...string) (string, error) { return "", os.ErrNotExist }); err == nil {
		t.Error("without git nothing is known")
	}
}

func TestInRepository(t *testing.T) {
	dir := t.TempDir()
	if inRepository(filepath.Join(dir, "a", "key")) {
		t.Skip("the temporary folder is inside a repository")
	}
	os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
	if !inRepository(filepath.Join(dir, "a", "key")) {
		t.Error("a folder of a repository was not seen as one")
	}
}

// The flags rebuild uses are those of build.ps1 and of the container image;
// with others no published program could come out the same.
func TestBuildFlags(t *testing.T) {
	want := strings.Join(buildFlags("V")[:3], " ")
	for file, n := range map[string]int{"build.ps1": 2, filepath.Join("deploy", "docker", "Dockerfile"): 1} {
		b, err := os.ReadFile(filepath.Join("..", "..", file))
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(b), `-ldflags="`, `-ldflags "`)
		if got := strings.Count(text, "go "+want+` -ldflags "-s -w -X main.Version=$`); got != n {
			t.Errorf("%s builds %d times with the flags of rebuild, want %d", file, got, n)
		}
	}
}

func TestImage(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, listName)
	os.WriteFile(list, []byte(strings.Repeat("a", 64)+"  x.zip\n"), 0o644)
	good := "sha256:" + strings.Repeat("b", 64)
	for _, bad := range []string{"", strings.Repeat("b", 64), "sha256:b", good + "\n" + strings.Repeat("c", 64) + "  y.zip"} {
		if image([]string{"-version", v, "-digest", bad, "-dist", dir}) == nil {
			t.Errorf("%q was taken as a digest", bad)
		}
	}
	for range 2 { // the second time it is there already
		if err := image([]string{"-version", v, "-digest", good, "-dist", dir}); err != nil {
			t.Fatal(err)
		}
	}
	if image([]string{"-version", v, "-digest", "sha256:" + strings.Repeat("c", 64), "-dist", dir}) == nil {
		t.Error("a second image was taken for the same version")
	}
	b, _ := os.ReadFile(list)
	if got := selfcheck.ParseSums(b); len(got) != 2 || got[relsign.ImagePrefix+v] != strings.Repeat("b", 64) {
		t.Errorf("the list: %s", b)
	}
}
