package admindir

import (
	"strings"
	"testing"
)

const user = "S-1-5-21-1111111111-2222222222-3333333333-1001"

// Security descriptors as Windows writes them, several read from a real
// computer: Program Files\whitehat and its program, and a ProgramData\whitehat
// that an account made.
func TestSDDLProblem(t *testing.T) {
	for _, c := range []struct{ sddl, want string }{
		// Program Files\whitehat: TrustedInstaller, SYSTEM, Administrators;
		// Users and app packages read; CREATOR OWNER passes rights on.
		{"O:BAG:" + user + "D:AI(A;ID;FA;;;" + trustedInstaller + ")(A;CIIOID;GA;;;" + trustedInstaller + ")(A;ID;FA;;;SY)(A;OICIIOID;GA;;;SY)(A;ID;FA;;;BA)(A;OICIIOID;GA;;;BA)(A;ID;0x1200a9;;;BU)(A;OICIIOID;GXGR;;;BU)(A;OICIIOID;GA;;;CO)(A;ID;0x1200a9;;;AC)(A;OICIIOID;GXGR;;;AC)(A;ID;0x1200a9;;;S-1-15-2-2)(A;OICIIOID;GXGR;;;S-1-15-2-2)", ""},
		{"O:BAG:" + user + "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)(A;ID;0x1200a9;;;AC)(A;ID;0x1200a9;;;S-1-15-2-2)", ""},
		// The folder as Ensure makes it.
		{protectedSDDL, ""},
		{"O:SYD:P(A;;FA;;;SY)", ""},
		{"O:" + trustedInstaller + "D:(A;;FA;;;" + trustedInstaller + ")(A;;0x1200a9;;;BA)", ""},
		// Refusing rules take nothing away.
		{"O:BAD:(D;;FA;;;BU)(A;;FA;;;BA)", ""},
		// ProgramData\whitehat as an account made it: its owner, and Users may
		// add files (DCLCRPCR on folders).
		{"O:" + user + "G:" + user + "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;ID;FA;;;" + user + ")(A;OICIIOID;GA;;;CO)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)", "owned by an account that is not an administrator (" + user},
		{"O:BAG:" + user + "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)", "Users may change it"},
		{"O:BAD:(A;;FA;;;BA)(A;;0x1301bf;;;AU)", "Authenticated Users may change it"},
		{"O:BAD:(A;;FA;;;BA)(A;;GW;;;WD)", "Everyone may change it"},
		{"O:BAD:(A;;FA;;;BA)(A;;SD;;;" + user + ")", user + " may change it"},
		{"O:BAD:(A;;FA;;;BA)(A;;WDWO;;;BU)", "Users may change it"},
		{"O:BAD:NO_ACCESS_CONTROL", "no access rules"},
		{"O:" + user + "D:(A;;FA;;;BA)", "not an administrator"},
		// What this check cannot read counts against it.
		{"D:(A;;FA;;;BA)", "owner could not be read"},
		{"O:BA", "access rules could not be read"},
		{"O:BA;FA;;;WD)D:", "access rules could not be read"},
		{"O:BAD:(A;;ZZ;;;BU)", unread},
		{"O:BAD:(A;;0xZZ;;;BU)", unread},
		{"O:BAD:(A;;FA;;BU)", unread},
		{"O:BAD:(A;;FX;FA;;;WD)", unread},
		{"O:BAD:(AU;SA;FA;;;BU)", unread},
		{`O:BAD:(XA;;FA;;;BU;(@User.x == "y"))`, unread},
	} {
		got := sddlProblem(c.sddl)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.sddl, got, c.want)
		}
	}
}

func TestMask(t *testing.T) {
	for s, want := range map[string]uint32{"FA": 0x1F01FF, "0x1200a9": 0x1200a9, "GXGR": 0xA0000000, "DCLCRPCR": 0x116} {
		if got, ok := mask(s); !ok || got != want {
			t.Errorf("%s: %#x %v", s, got, ok)
		}
	}
	for _, s := range []string{"", "F", "FAX", "QQ", "0x", "0x1FFFFFFFF"} {
		if _, ok := mask(s); ok {
			t.Errorf("%q was read", s)
		}
	}
}
