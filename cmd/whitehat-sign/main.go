// whitehat-sign is the owner's tool for signing a release of whitehat. It is
// not part of a release and is run from the source:
//
//	go run ./cmd/whitehat-sign keygen -name main -out <file outside this repository>
//	go run ./cmd/whitehat-sign image  -version 1.2.3 -digest sha256:<hex>
//	go run ./cmd/whitehat-sign sign   -version 1.2.3 -key <that file>
//	go run ./cmd/whitehat-sign verify -version 1.2.3
//	go run ./cmd/whitehat-sign rebuild -version 1.2.3
//	go run ./cmd/whitehat-sign pack -dir <folder> -out <zip> -time <time>
//
// keygen makes a key: the private half goes into the file named, locked with a
// passphrase, and the public half into internal/relsign/keys, from where it is
// compiled into whitehat. image adds the container image to the list. sign
// first checks that dist holds the packages the list names and nothing else,
// then asks for the passphrase and writes the signature beside the list. It
// refuses a key the last release does not carry. verify says whether a key of
// this source signed the list. rebuild builds the programs again and compares
// them with the list. pack is the part of build.ps1 that makes the packages.
//
// It reads the passphrase from the keyboard and nowhere else, stores it
// nowhere, and reaches no network (the go command that rebuild runs may fetch
// the Go release that go.mod names). See docs/RELEASING.md.
package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"whitehat/internal/collect"
	"whitehat/internal/hidden"
	"whitehat/internal/relsign"
	"whitehat/internal/relsign/lockedkey"
	"whitehat/internal/selfcheck"
)

const listName = "SHA256SUMS.txt"

func main() {
	err := errors.New("usage: whitehat-sign keygen | image | sign | verify | rebuild | pack (-h after one of them for its options)")
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "keygen":
			err = keygen(os.Args[2:])
		case "sign":
			err = sign(os.Args[2:])
		case "verify":
			err = verify(os.Args[2:])
		case "image":
			err = image(os.Args[2:])
		case "rebuild":
			err = rebuild(os.Args[2:])
		case "pack":
			err = pack(os.Args[2:])
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "whitehat-sign:", err)
		os.Exit(1)
	}
}

var keyboard = bufio.NewReader(os.Stdin)

func passphrase(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	restore, unseen := hidden.Input()
	line, err := keyboard.ReadString('\n')
	restore()
	if unseen {
		fmt.Fprintln(os.Stderr)
	}
	if err != nil && line == "" {
		return "", errors.New("no passphrase was typed")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// inRepository reports whether path lies in a git repository, where a private
// key could be committed by accident.
func inRepository(path string) bool {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		if dir == filepath.Dir(dir) {
			return false
		}
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	name := fs.String("name", "", "a short name for the key, such as main or spare")
	out := fs.String("out", "", "the file for the private half, outside any repository")
	pubDir := fs.String("keys", filepath.Join("internal", "relsign", "keys"), "folder for the public half")
	fs.Parse(args)
	if *name == "" || *out == "" {
		return errors.New("keygen needs -name and -out")
	}
	path, err := filepath.Abs(*out)
	if err != nil {
		return err
	}
	if inRepository(path) {
		return fmt.Errorf("%s is inside a git repository; keep the private half somewhere else", path)
	}
	if st, err := os.Stat(*pubDir); err != nil || !st.IsDir() {
		return fmt.Errorf("there is no folder %s; run this from the repository folder", *pubDir)
	}
	pubFile := filepath.Join(*pubDir, *name+".pub")
	for _, p := range []string{path, pubFile} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			return fmt.Errorf("%s is already there, and a key is never written over", p)
		}
	}
	fmt.Fprintf(os.Stderr, "Choose a passphrase for this key, of at least %d characters. It is stored nowhere, and without it the key is of no use.\n", lockedkey.MinPassphrase)
	pass, err := passphrase("Passphrase: ")
	if err != nil {
		return err
	}
	again, err := passphrase("The same passphrase again: ")
	if err != nil {
		return err
	}
	if pass != again {
		return errors.New("the two were not the same; no key was made")
	}
	k, file, err := lockedkey.New(*name, pass)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := create(path, file, 0o600); err != nil {
		return err
	}
	if err := create(pubFile, []byte(relsign.FormatKey(k)), 0o644); err != nil {
		return err
	}
	fmt.Printf("The key %q is made.\n  private half (locked): %s\n  public half:           %s\n", *name, path, pubFile)
	return nil
}

// create writes a file that must not be there yet.
func create(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	version := fs.String("version", "", "the version that is released, such as 1.2.3")
	key := fs.String("key", "", "the file keygen made")
	dist := fs.String("dist", "dist", "the folder build.ps1 filled")
	byHand := fs.Bool("by-hand", false, "sign with a key the last release does not carry: no computer will update itself to this release, so each needs it installed by hand")
	fs.Parse(args)
	if *version == "" || *key == "" {
		return errors.New("sign needs -version and -key")
	}
	sums, err := os.ReadFile(filepath.Join(*dist, listName))
	if err != nil {
		return err
	}
	lines, err := checkDist(*dist, *version, sums)
	if err != nil {
		return fmt.Errorf("%w; nothing was signed", err)
	}
	fmt.Printf("Release %s, checked against the files in %s:\n", *version, *dist)
	for _, l := range lines {
		fmt.Println("  " + l)
	}
	fmt.Printf("And the container image, which is not checked here; its digest comes from the run that published it:\n  %s\n", selfcheck.ParseSums(sums)[relsign.ImagePrefix+*version])
	file, err := os.ReadFile(*key)
	if err != nil {
		return err
	}
	fmt.Printf("\nEvery whitehat that updates itself will install what you sign now.\nType the version to go on: ")
	line, _ := keyboard.ReadString('\n')
	if strings.TrimSpace(line) != *version {
		return errors.New("that is not the version; nothing was signed")
	}
	pass, err := passphrase("Passphrase of the key: ")
	if err != nil {
		return err
	}
	name, priv, err := lockedkey.Open(file, pass)
	if err != nil {
		return err
	}
	sig, err := relsign.Sign(priv, *version, sums)
	if err != nil {
		return err
	}
	// A signature by a key whitehat does not carry would stop every computer
	// from updating, so it is never written.
	by, err := relsign.Verify(relsign.Keys(), *version, sums, []byte(sig))
	if err != nil {
		return fmt.Errorf("the key %q signed, but whitehat would not take it: %v. Is its public half in internal/relsign/keys? Nothing was written", name, err)
	}
	// Nor is one by a key the installed whitehats do not know yet: they would
	// refuse the very release that brings it.
	for _, k := range relsign.Keys() {
		if k.Name != by || *byHand {
			continue
		}
		last, known, err := knownBefore(*version, k, git)
		if err != nil {
			return fmt.Errorf("it could not be seen which keys the last release carries: %w; nothing was written", err)
		}
		if !known {
			return fmt.Errorf("release %s does not carry the key %q, so no computer that runs it would install this release by itself. Sign with a key that release carries, or add -by-hand; nothing was written", last, by)
		}
	}
	out := filepath.Join(*dist, relsign.Name)
	if err := os.WriteFile(out, []byte(sig), 0o644); err != nil {
		return err
	}
	fmt.Printf("Signed with the key %q: %s\n", name, out)
	return nil
}

// git asks the repository this is run in.
func git(args ...string) (string, error) {
	out, err := exec.Command("git", args...).Output()
	return string(out), err
}

// knownBefore reports whether the release before version carries k. It is true
// for the first signed release: what came before checks no signature.
func knownBefore(version string, k relsign.Key, git func(...string) (string, error)) (last string, known bool, err error) {
	tags, err := git("tag", "--list", "v*")
	if err != nil {
		return "", false, fmt.Errorf("git tag: %w", err)
	}
	for _, t := range strings.Fields(tags) {
		v := strings.TrimPrefix(t, "v")
		if selfcheck.Released(v) && collect.CompareDotted(v, version) < 0 && (last == "" || collect.CompareDotted(v, last) > 0) {
			last = v
		}
	}
	if last == "" {
		return "", true, nil
	}
	files, err := git("ls-tree", "--name-only", "v"+last, "internal/relsign/keys/")
	if err != nil {
		return last, false, fmt.Errorf("git ls-tree: %w", err)
	}
	signed := false
	for _, f := range strings.Fields(files) {
		if !strings.HasSuffix(f, ".pub") {
			continue
		}
		signed = true
		text, err := git("show", "v"+last+":"+f)
		if err != nil {
			return last, false, fmt.Errorf("git show: %w", err)
		}
		if old, err := relsign.ParseKey(text); err == nil && old.Pub.Equal(k.Pub) {
			return last, true, nil
		}
	}
	return last, !signed, nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	version := fs.String("version", "", "the version the list should be signed for")
	dist := fs.String("dist", "dist", "the folder with the list and its signature")
	files := fs.Bool("files", false, "also check the packages in that folder against the list")
	fs.Parse(args)
	sums, err := os.ReadFile(filepath.Join(*dist, listName))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(filepath.Join(*dist, relsign.Name))
	if err != nil {
		return err
	}
	name, err := relsign.Verify(relsign.Keys(), *version, sums, sig)
	if err != nil {
		return fmt.Errorf("the list of release %s: %w", *version, err)
	}
	if *files {
		if _, err := checkDist(*dist, *version, sums); err != nil {
			return err
		}
	}
	fmt.Printf("The list of release %s is signed with the key %q.\n", *version, name)
	return nil
}

// targets are the platforms of a release, as build.ps1 builds them.
var targets = [][2]string{{"windows", "amd64"}, {"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "amd64"}, {"darwin", "arm64"}}

// checkDist says what a list names, after checking that it names the files of
// this release and nothing else, that each package in dist is the one named,
// that the program inside each package is the program named, and that dist
// holds no file the list does not name: whatever is there gets published. The
// container image is not looked at; only its line has to be there.
func checkDist(dist, version string, sums []byte) ([]string, error) {
	if !selfcheck.Released(version) {
		return nil, fmt.Errorf("%q is not the version of a release", version)
	}
	want := selfcheck.ParseSums(sums)
	if n := len(strings.Split(strings.TrimSpace(string(sums)), "\n")); n != len(want) {
		return nil, fmt.Errorf("the list has %d lines and names %d files", n, len(want))
	}
	known := map[string]bool{relsign.ImagePrefix + version: true}
	there := map[string]bool{listName: true, relsign.Name: true}
	var setup []byte
	read := func(name string) ([]byte, error) {
		known[name], there[name] = true, true
		b, err := os.ReadFile(filepath.Join(dist, name))
		if err != nil {
			return nil, err
		}
		if want[name] == "" {
			return nil, fmt.Errorf("the list does not name %s", name)
		}
		if got := sum(b); got != want[name] {
			return nil, fmt.Errorf("%s is not the file the list names (its hash is %s)", name, got)
		}
		return b, nil
	}
	setup, err := read(selfcheck.SetupName(version))
	if err != nil {
		return nil, err
	}
	for _, t := range targets {
		zipName := fmt.Sprintf("whitehat-%s-%s-%s.zip", version, t[0], t[1])
		b, err := read(zipName)
		if err != nil {
			return nil, err
		}
		program, err := programIn(b, t[0])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", zipName, err)
		}
		name := selfcheck.ExeName(t[0], t[1])
		known[name] = true
		if want[name] == "" || sum(program) != want[name] {
			return nil, fmt.Errorf("the program in %s is not the one the list names as %s", zipName, name)
		}
		if t[0] == "windows" && !bytes.Contains(setup, program) {
			return nil, errors.New("the setup program does not carry the whitehat.exe the list names")
		}
	}
	if want[relsign.ImagePrefix+version] == "" {
		return nil, fmt.Errorf("the list does not name the container image (a line with its digest and %s%s)", relsign.ImagePrefix, version)
	}
	entries, err := os.ReadDir(dist)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() && !there[e.Name()] { // a folder, such as winget, is not uploaded
			return nil, fmt.Errorf("%s holds %s, which is no file of release %s", dist, e.Name(), version)
		}
	}
	var names, lines []string
	for name := range want {
		if !known[name] {
			return nil, fmt.Errorf("the list names %s, which is no file of release %s", name, version)
		}
		if name != relsign.ImagePrefix+version {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		lines = append(lines, want[name][:16]+"...  "+name)
	}
	return lines, nil
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// programIn returns the whitehat program of a package.
func programIn(archive []byte, goos string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	want := "whitehat"
	if goos == "windows" {
		want += ".exe"
	}
	var found []byte
	for _, e := range zr.File {
		parts := strings.Split(strings.ReplaceAll(e.Name, `\`, "/"), "/")
		if len(parts) != 2 || parts[1] != want {
			continue
		}
		if found != nil {
			return nil, errors.New("it holds two programs")
		}
		rc, err := e.Open()
		if err != nil {
			return nil, err
		}
		found, err = io.ReadAll(io.LimitReader(rc, 256<<20))
		rc.Close()
		if err != nil {
			return nil, err
		}
	}
	if found == nil {
		return nil, errors.New("it holds no whitehat program")
	}
	return found, nil
}
