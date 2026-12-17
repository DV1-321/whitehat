package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"whitehat/internal/relsign"
	"whitehat/internal/selfcheck"
)

// rebuild builds the programs of a release again from the source it is run
// in, and compares them with the list of hashes of that release. The same
// source, Go release and flags give the same bytes on any computer, so a
// program that differs was not made from this source. Run it in the source of
// the release's tag; .github/workflows/daily.yml does so every day.
//
// The zips are not compared: a zip carries the times of its files. What is in
// them is: the program of each is named in the list by itself.

// buildFlags are the flags of build.ps1 and of the container image; a test
// compares them.
func buildFlags(version string) []string {
	return []string{"build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w -X main.Version=" + version}
}

// payload is where the setup program takes whitehat.exe from when it is
// built; git ignores it.
var payload = filepath.Join("cmd", "whitehat-setup", "payload", "whitehat.exe")

func rebuild(args []string) error {
	fs := flag.NewFlagSet("rebuild", flag.ExitOnError)
	version := fs.String("version", "", "the version of the release")
	sumsFile := fs.String("sums", filepath.Join("dist", listName), "the list of hashes of that release")
	fs.Parse(args)
	if !selfcheck.Released(*version) {
		return fmt.Errorf("%q is not the version of a release", *version)
	}
	b, err := os.ReadFile(*sumsFile)
	if err != nil {
		return err
	}
	if _, err := os.Stat(payload); err == nil {
		return fmt.Errorf("%s is already there; a build is going on, or one was cut short: remove it and run this again", payload)
	}
	sums := selfcheck.ParseSums(b)
	tmp, err := os.MkdirTemp("", "whitehat-rebuild-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	var differ []string
	compare := func(name, file string) error {
		got, err := selfcheck.Sum(file)
		if err != nil {
			return err
		}
		verdict := "the same"
		if sums[name] != got {
			verdict = "NOT THE SAME"
			differ = append(differ, name)
		}
		fmt.Printf("%-13s %s\n  built here: %s\n  in the list: %s\n", verdict, name, got, orNone(sums[name]))
		return nil
	}
	for _, t := range targets {
		name := selfcheck.ExeName(t[0], t[1])
		file := filepath.Join(tmp, name)
		if err := goBuild(*version, t[0], t[1], file, "./cmd/whitehat"); err != nil {
			return err
		}
		if err := compare(name, file); err != nil {
			return err
		}
	}
	exe, err := os.ReadFile(filepath.Join(tmp, selfcheck.ExeName("windows", "amd64")))
	if err != nil {
		return err
	}
	if err := create(payload, exe, 0o644); err != nil {
		return err
	}
	defer os.Remove(payload)
	setup := filepath.Join(tmp, selfcheck.SetupName(*version))
	if err := goBuild(*version, "windows", "amd64", setup, "./cmd/whitehat-setup"); err != nil {
		return err
	}
	if err := compare(selfcheck.SetupName(*version), setup); err != nil {
		return err
	}
	if len(differ) > 0 {
		return fmt.Errorf("this source does not give %d of the published programs of release %s: %s", len(differ), *version, strings.Join(differ, ", "))
	}
	fmt.Printf("Every program of release %s is what this source gives.\n", *version)
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "(not named)"
	}
	return s
}

func goBuild(version, goos, goarch, out, pkg string) error {
	cmd := exec.Command("go", append(buildFlags(version), "-o", out, pkg)...)
	cmd.Stderr = os.Stderr
	// What this computer is set to must not change what is built.
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		switch strings.ToUpper(k) {
		case "GOFLAGS", "GOOS", "GOARCH", "CGO_ENABLED", "GOWORK", "GOEXPERIMENT", "GOAMD64", "GOARM64", "GOFIPS140", "GOENV":
		default:
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0", "GOWORK=off", "GOENV=off")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("building %s for %s/%s: %w", pkg, goos, goarch, err)
	}
	return nil
}

// image adds the container image to the list, so that the signature covers
// it: "<digest>  whitehat-image-<version>".
func image(args []string) error {
	fs := flag.NewFlagSet("image", flag.ExitOnError)
	version := fs.String("version", "", "the version of the release")
	digest := fs.String("digest", "", "the digest of its image, sha256:...")
	dist := fs.String("dist", "dist", "the folder build.ps1 filled")
	fs.Parse(args)
	if !selfcheck.Released(*version) {
		return fmt.Errorf("%q is not the version of a release", *version)
	}
	line := strings.TrimPrefix(*digest, "sha256:") + "  " + relsign.ImagePrefix + *version + "\n"
	if !strings.HasPrefix(*digest, "sha256:") || selfcheck.ParseSums([]byte(line))[relsign.ImagePrefix+*version] == "" {
		return errors.New("-digest must be sha256: and 64 hex digits")
	}
	path := filepath.Join(*dist, listName)
	sums, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	switch have := selfcheck.ParseSums(sums)[relsign.ImagePrefix+*version]; {
	case "sha256:"+have == *digest:
		return nil
	case have != "":
		return errors.New("the list already names another image for this version")
	}
	if len(sums) > 0 && sums[len(sums)-1] != '\n' {
		sums = append(sums, '\n')
	}
	return os.WriteFile(path, append(sums, line...), 0o644)
}
