//go:build windows

package admins

import (
	"os"
	"testing"
)

// aGroup is a group GroupRe lets through on this system.
const aGroup = "administrators"

// TestRealMembers reads this computer's administrators group. It changes
// nothing and needs no administrator rights, but starts PowerShell, so it
// runs only when asked to:
//
//	WHITEHAT_ADMINS_REAL=1 go test -run TestRealMembers -v ./internal/admins/
func TestRealMembers(t *testing.T) {
	if os.Getenv("WHITEHAT_ADMINS_REAL") != "1" {
		t.Skip("reads this computer's administrators group; set WHITEHAT_ADMINS_REAL=1 to try it (it changes nothing)")
	}
	ms, err := Members(ctx)
	if err != nil || len(ms) == 0 {
		t.Fatalf("members: %v %v", ms, err)
	}
	for _, m := range ms {
		if m.Group != "administrators" || m.Name == "" {
			t.Errorf("%+v", m)
		}
	}
	t.Logf("%d members", len(ms))
}

func TestGroupReWindows(t *testing.T) {
	for _, g := range []string{"Administrators", "Administratoren", "sudo", "admin", "administrators ", "S-1-5-32-544"} {
		if GroupRe.MatchString(g) {
			t.Errorf("%q let through", g)
		}
	}
}
