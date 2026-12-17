package main

import (
	"archive/zip"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// pack writes the package of a release for one platform: the folder named,
// as one zip. It is here because Windows, where a release is built, has no
// word for "this file may be started", and a zip made there says nothing of
// it: on Linux and macOS nobody could start what came out.
func pack(args []string) error {
	fs := flag.NewFlagSet("pack", flag.ExitOnError)
	dir := fs.String("dir", "", "the folder to pack; its name is the first part of every name in the package")
	out := fs.String("out", "", "the zip to write, which must not be there yet")
	at := fs.String("time", "", "the time every file gets, such as 2026-01-02T15:04:05Z (the time of the commit: the same source then gives the same package)")
	fs.Parse(args)
	if *dir == "" || *out == "" || *at == "" {
		return errors.New("pack needs -dir, -out and -time")
	}
	when, err := time.Parse(time.RFC3339, *at)
	if err != nil {
		return fmt.Errorf("-time: %w", err)
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	err = packTo(f, *dir, when)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*out)
	}
	return err
}

// packTo writes the files of dir in the order of their names. It refuses
// anything that is neither a file nor a folder, such as a link: what it leads
// to would come from outside the folder.
func packTo(w io.Writer, dir string, when time.Time) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	z := zip.NewWriter(w)
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(filepath.Dir(dir), p)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: when.UTC()}
		switch {
		case d.IsDir():
			h.Name, h.Method = name+"/", zip.Store
			h.SetMode(fs.ModeDir | 0o755)
			_, err := z.CreateHeader(h)
			return err
		case !d.Type().IsRegular():
			return fmt.Errorf("%s is neither a file nor a folder", p)
		}
		h.SetMode(0o644)
		if startable(name) {
			h.SetMode(0o755)
		}
		to, err := z.CreateHeader(h)
		if err != nil {
			return err
		}
		from, err := os.Open(p)
		if err != nil {
			return err
		}
		defer from.Close()
		_, err = io.Copy(to, from)
		return err
	})
	if err != nil {
		return err
	}
	return z.Close()
}

// startable reports whether a file of a package is one to start: the program
// itself, beside the README, and the shell scripts.
func startable(name string) bool {
	return strings.Count(name, "/") == 1 && path.Base(name) == "whitehat" || path.Ext(name) == ".sh"
}
