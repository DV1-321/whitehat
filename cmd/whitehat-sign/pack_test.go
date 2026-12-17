package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"whitehat/internal/selfcheck"
)

func TestPack(t *testing.T) {
	top := t.TempDir()
	name := "whitehat-" + v + "-linux-amd64"
	dir := filepath.Join(top, name)
	for f, text := range map[string]string{
		"whitehat":                 "the program",
		"README.md":                "read me",
		"scripts/pool-sync.sh":     "#!/bin/sh\n",
		"skills/whitehat/SKILL.md": "a skill",
	} {
		f = filepath.Join(dir, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(top, "a.zip")
	if err := pack([]string{"-dir", dir, "-out", out, "-time", "2026-01-02T15:04:05-07:00"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]os.FileMode{}
	for _, f := range z.File {
		modes[f.Name] = f.Mode()
		if want := time.Date(2026, 1, 2, 22, 4, 5, 0, time.UTC); !f.Modified.Equal(want) {
			t.Errorf("%s is of %s", f.Name, f.Modified)
		}
	}
	for f, want := range map[string]os.FileMode{
		"":                         os.ModeDir | 0o755,
		"whitehat":                 0o755,
		"README.md":                0o644,
		"scripts/":                 os.ModeDir | 0o755,
		"scripts/pool-sync.sh":     0o755,
		"skills/whitehat/SKILL.md": 0o644,
	} {
		if got, ok := modes[name+"/"+f]; !ok || got != want {
			t.Errorf("%s: %v, %v", f, got, ok)
		}
	}
	// The updater and the signing both find the program in it.
	if p, err := selfcheck.Unpack(b, v, "linux", "amd64", 1<<20); err != nil || string(p) != "the program" {
		t.Errorf("%q, %v", p, err)
	}
	if p, err := programIn(b, "linux"); err != nil || string(p) != "the program" {
		t.Errorf("%q, %v", p, err)
	}
	// The same folder gives the same package, and one that is there stays.
	again := filepath.Join(top, "b.zip")
	if err := pack([]string{"-dir", dir, "-out", again, "-time", "2026-01-02T22:04:05Z"}); err != nil {
		t.Fatal(err)
	}
	if c, _ := os.ReadFile(again); !bytes.Equal(b, c) {
		t.Error("another package from the same folder")
	}
	if err := pack([]string{"-dir", dir, "-out", out, "-time", "2026-01-02T22:04:05Z"}); err == nil {
		t.Error("a package was written over")
	}
	if os.Symlink(filepath.Join(top, "a.zip"), filepath.Join(dir, "link")) == nil {
		out := filepath.Join(top, "c.zip")
		if err := pack([]string{"-dir", dir, "-out", out, "-time", "2026-01-02T22:04:05Z"}); err == nil {
			t.Error("a link was packed")
		}
		if _, err := os.Lstat(out); err == nil {
			t.Error("half a package was left")
		}
	}
}
