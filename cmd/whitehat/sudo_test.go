package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Started with sudo, whitehat does its work in the folder of the person who
// typed the command. The tests must not: they forget who that was, and a test
// about it names somebody itself.
//
// The tests also run as root (and on Windows, where "/Applications" is a
// folder on the current drive), so the places whitehat puts its menu entry,
// its Mac app and its notice at sign-in are moved into a folder of the
// tests' own first: a test that takes the hourly job through its turn must
// never write the computer's real ones.
func TestMain(m *testing.M) {
	// A page that a test opens downloads the threat data with its own program,
	// which is this one: that must not run the tests once more.
	if len(os.Args) > 1 && os.Args[1] == "feeds" {
		os.Exit(0)
	}
	for _, name := range []string{"SUDO_USER", "PKEXEC_UID", "WHITEHAT_ENV", "WHITEHAT_DATA"} {
		os.Unsetenv(name)
	}
	top, err := os.MkdirTemp("", "whitehat-places-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "no folder for the tests:", err)
		os.Exit(2)
	}
	menuFile = filepath.Join(top, "usr", "share", "applications", "whitehat.desktop")
	macApp = filepath.Join(top, "Applications", "Tenkai whitehat.app")
	noticeAgent = filepath.Join(top, "Library", "LaunchAgents", "whitehat.notice.plist")
	noticeStart = filepath.Join(top, "etc", "xdg", "autostart", "whitehat-notice.desktop")
	code := m.Run()
	os.RemoveAll(top)
	os.Exit(code)
}
