//go:build linux

package admins

import (
	"os"
	"testing"
)

// aGroup is a group GroupRe lets through on this system.
const aGroup = "sudo"

// TestRealMembersLinux reads this computer's /etc/group and /etc/passwd. It
// changes nothing and runs no program.
func TestRealMembersLinux(t *testing.T) {
	if _, err := os.Stat(groupFile); err != nil {
		t.Skipf("no %s here: %v", groupFile, err)
	}
	ms, err := Members(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if !GroupRe.MatchString(m.Group) || !m.Enabled || !m.Local || m.Name == "" {
			t.Errorf("%+v", m)
		}
	}
	t.Logf("%d members", len(ms))
}

func TestGroupReLinux(t *testing.T) {
	for _, g := range []string{"sudo", "wheel", "admin"} {
		if !GroupRe.MatchString(g) {
			t.Errorf("%q refused", g)
		}
	}
	for _, g := range []string{"root", "adm", "staff", "administrators", "Sudo", "sudo\n", "sudoers"} {
		if GroupRe.MatchString(g) {
			t.Errorf("%q let through", g)
		}
	}
}
