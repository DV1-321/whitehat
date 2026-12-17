package main

import (
	"os"
	"testing"
)

// Started with sudo, whitehat does its work in the folder of the person who
// typed the command. The tests must not: they forget who that was, and a test
// about it names somebody itself.
func TestMain(m *testing.M) {
	for _, name := range []string{"SUDO_USER", "PKEXEC_UID", "WHITEHAT_ENV", "WHITEHAT_DATA"} {
		os.Unsetenv(name)
	}
	os.Exit(m.Run())
}
