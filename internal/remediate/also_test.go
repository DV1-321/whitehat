package remediate

import (
	"testing"

	"whitehat/internal/charter"
)

// The charter's list and the catalogue's marks are the same three controls.
func TestAlsoList(t *testing.T) {
	n := 0
	for _, c := range Controls {
		if c.Also {
			n++
			if !charter.AlsoAllowed[c.ID] {
				t.Errorf("%s is marked Also but the charter cannot name it", c.ID)
			}
			if c.Safe || c.Manual || c.NeedsTarget {
				t.Errorf("%s: Also does not go with Safe, Manual or NeedsTarget", c.ID)
			}
		}
	}
	if n != len(charter.AlsoAllowed) {
		t.Errorf("%d controls marked, %d in the charter's list", n, len(charter.AlsoAllowed))
	}
}

func TestMayAlone(t *testing.T) {
	by := map[string]Control{}
	for _, c := range Controls {
		by[c.ID] = c
	}
	if !by["firewall-on"].MayAlone(nil) {
		t.Error("a safe control needs no naming")
	}
	if by["smb1-off"].MayAlone(nil) || by["smb1-off"].MayAlone([]string{"guest-off"}) {
		t.Error("smb1-off without being named")
	}
	if !by["smb1-off"].MayAlone([]string{"guest-off", "smb1-off"}) {
		t.Error("smb1-off when named")
	}
	// Naming something outside the three adds nothing.
	if by["env-acl"].MayAlone([]string{"env-acl"}) {
		t.Error("env-acl can never be done alone")
	}
	if got := len(AloneControls(nil)); got != len(SafeControls()) {
		t.Errorf("no additions: %d controls, want %d", got, len(SafeControls()))
	}
	if got := len(AloneControls([]string{"smb1-off", "env-acl", "nonsense"})); got != len(SafeControls())+1 {
		t.Errorf("one addition: %d", got)
	}
}
