package assess

import (
	"testing"

	"whitehat/internal/snapshot"
)

// An inventory of the wrong kind for its host is not assessed, and that is
// itself a finding: a host must not be able to go quiet by sending one.
func TestWrongPlatformIsAFinding(t *testing.T) {
	s := phoneSnap(nil)
	c := phoneRun(t, s).Charter
	s.Platform = "windows"
	r := Run(Input{Charter: c, Snapshots: map[string]*snapshot.Snapshot{"phone1": s}, Now: Now})
	f, ok := keys(r)["coverage/phone1/wrong-platform"]
	if !ok || f.Severity != "high" || len(r.Findings) != 1 {
		t.Fatalf("findings: %+v", r.Findings)
	}
}
