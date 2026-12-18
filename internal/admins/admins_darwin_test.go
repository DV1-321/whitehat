//go:build darwin

package admins

import (
	"os"
	"testing"
)

// aGroup is a group GroupRe lets through on this system.
const aGroup = "admin"

// TestRealMembersMac reads this Mac's admin group with dscl. It changes
// nothing; it runs only when asked to:
//
//	WHITEHAT_ADMINS_REAL=1 go test -run TestRealMembersMac -v ./internal/admins/
func TestRealMembersMac(t *testing.T) {
	if os.Getenv("WHITEHAT_ADMINS_REAL") != "1" {
		t.Skip("reads this Mac's admin group; set WHITEHAT_ADMINS_REAL=1 to try it (it changes nothing)")
	}
	ms, err := Members(ctx)
	if err != nil || len(ms) == 0 {
		t.Fatalf("members: %v %v", ms, err)
	}
	t.Logf("%+v", ms)
}

func TestGroupReMac(t *testing.T) {
	for _, g := range []string{"wheel", "staff", "sudo", "administrators", "Admin"} {
		if GroupRe.MatchString(g) {
			t.Errorf("%q let through", g)
		}
	}
}
