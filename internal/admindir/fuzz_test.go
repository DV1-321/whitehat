package admindir

import (
	"strings"
	"testing"
)

// Whether a file is safe is read from its access rules. Whatever rules stand
// before it, one that lets everyone change the file is seen; and without an
// administrator as owner nothing is safe.
func FuzzSDDL(f *testing.F) {
	for _, s := range []string{
		"O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)",
		"O:SYG:SYD:(A;;FA;;;WD)", "O:BAD:(D;;FA;;;WD)(A;;GR;;;BU)", "O:BAD:NO_ACCESS_CONTROL", "O:BAD:", "",
		"O:BAD:(XA;;FX;;;BU;(x))S:(AU;;FA;;;WD)", "O:BA;FA;;;WD)D:",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if sddlProblem(s) != "" {
			return
		}
		if m := ownerRe.FindStringSubmatch(s); m == nil || !owners[m[1]] {
			t.Fatalf("no administrator owns %q", s)
		}
		// The same rules with one more that lets everyone write, put at the
		// front and at the end of the list.
		head := len(ownerRe.FindString(s))
		loc := daclRe.FindStringSubmatchIndex(s[head:])
		for _, at := range []int{head + loc[4], head + loc[5]} {
			for _, rule := range []string{"(A;;FA;;;WD)", "(A;OICI;GW;;;BU)", "(A;;0x40000000;;;AU)", "(A;;WD;;;S-1-5-21-1-2-3-1001)"} {
				if worse := s[:at] + rule + s[at:]; sddlProblem(worse) == "" {
					t.Fatalf("not seen: %q", worse)
				}
			}
		}
		if strings.Contains(s, ";FA;;;WD)") && !strings.Contains(s, "(D;") && !strings.Contains(s, "S:") && !strings.Contains(s, "(XD;") && !strings.Contains(s, "(OD;") {
			t.Fatalf("everyone may change %q", s)
		}
	})
}
