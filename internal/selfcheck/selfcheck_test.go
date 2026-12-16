package selfcheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseSumsKeepsOnlyWellFormedLines(t *testing.T) {
	h := strings.Repeat("a", 64)
	got := ParseSums([]byte(h + "  whitehat-windows-amd64.exe\r\n" + h + " one-space\n" + "zz  short\n" + h + "  ../up\n" + h + "  ok.zip\n"))
	if len(got) != 2 || got["whitehat-windows-amd64.exe"] != h || got["ok.zip"] != h {
		t.Fatalf("%v", got)
	}
}

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "whitehat.exe")
	setup := filepath.Join(dir, "whitehat-setup.exe")
	os.WriteFile(exe, []byte("program"), 0o700)
	os.WriteFile(setup, []byte("setup"), 0o700)
	exeSum, _ := Sum(exe)
	setupSum, _ := Sum(setup)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	opt := Options{Exe: exe, Version: "0.3.61", GOOS: "windows", GOARCH: "amd64", Installed: true, Now: now,
		Folder: func(string) string { return "" },
		Sums:   map[string]string{"whitehat-windows-amd64.exe": exeSum, SetupName("0.3.61"): setupSum}}

	if r := Check(opt); r.Bad() || len(r.Files) != 2 || !strings.Contains(r.Text(), "are the published ones") {
		t.Fatalf("matching files: %+v\n%s", r, r.Text())
	}
	// One byte changed after the install.
	os.WriteFile(exe, []byte("progrbm"), 0o700)
	if r := Check(opt); !r.Differs() || !r.Bad() || !strings.Contains(r.Text(), "DIFFERS") || !strings.Contains(r.Text(), "selfcheck -repair") {
		t.Fatalf("a changed file was not seen: %+v\n%s", r, r.Text())
	}
	os.WriteFile(exe, []byte("program"), 0o700)

	// A release that does not publish the program's hash says so and is not
	// called fine or wrong.
	old := opt
	old.Sums = map[string]string{SetupName("0.3.61"): setupSum}
	if r := Check(old); r.Bad() || r.Files[0].State != "unlisted" || strings.Contains(r.Text(), "are the published ones") || !strings.Contains(r.Text(), "not every file") {
		t.Fatalf("unlisted: %+v\n%s", r, r.Text())
	}
	// A folder others can change is a problem by itself.
	loose := opt
	loose.Folder = func(string) string { return "Users may change it" }
	if r := Check(loose); !r.Bad() || r.Differs() || !strings.Contains(r.Text(), "CHANGEABLE") {
		t.Fatalf("folder: %+v", r)
	}
	// A build of one's own, or a list that could not be fetched, is neither.
	dev := opt
	dev.Version = "dev"
	if r := Check(dev); r.Bad() || r.Skipped == "" || len(r.Files) != 0 {
		t.Fatalf("dev: %+v", r)
	}
	off := opt
	off.Sums, off.SumsErr = nil, errors.New("no network")
	if r := Check(off); r.Bad() || !strings.Contains(r.Skipped, "no network") {
		t.Fatalf("offline: %+v", r)
	}
}

func TestFetchRefusesOtherAddresses(t *testing.T) {
	if _, err := Fetch(context.Background(), "https://example.test/SHA256SUMS.txt", "whitehat/test", 10); err == nil {
		t.Fatal("an address outside the release page was fetched")
	}
}
