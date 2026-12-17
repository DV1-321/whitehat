package main

import (
	"os"
	"path/filepath"
	"testing"
)

// With root's rights the threat data is that of the person whose folder it
// is; a folder that was named, and anything on Windows, stays as it is.
func TestDataOf(t *testing.T) {
	oOS, oEl := thisOS, elevated
	defer func() { thisOS, elevated = oOS, oEl }()
	t.Setenv("WHITEHAT_DATA", "")
	own, env := defaultData(), t.TempDir()
	elevated = func() bool { return true }
	thisOS = "windows"
	if got := dataOf(own, env); got != own {
		t.Errorf("Windows: %s", got)
	}
	thisOS = "linux"
	if got := dataOf("/srv/data", env); got != "/srv/data" {
		t.Errorf("named: %s", got)
	}
	elevated = func() bool { return false }
	if got := dataOf(own, env); got != own {
		t.Errorf("without root's rights: %s", got)
	}
	// Run as root itself, a folder of another account names that account's.
	elevated = func() bool { return true }
	if os.Geteuid() == 0 {
		a, err := lookup("daemon")
		if err != nil {
			t.Skip(err)
		}
		if err := os.Chown(env, 1, 1); err != nil {
			t.Fatal(err)
		}
		if got, want := dataOf(own, env), filepath.Join(a.Home, ".cache", "whitehat"); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

func TestLookup(t *testing.T) {
	if _, err := lookup("no-such-account-here"); err == nil {
		t.Error("an account that is not there was found")
	}
	if _, err := lookup("-h"); err == nil {
		t.Error("an option was taken for an account")
	}
	if os.Geteuid() >= 0 {
		if a, err := lookup("0"); err != nil || a.Name != "root" || !filepath.IsAbs(a.Home) {
			t.Errorf("root: %+v, %v", a, err)
		}
	}
}
