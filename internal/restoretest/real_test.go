package restoretest

import (
	"context"
	"os"
	"testing"
)

// TestRealTargets lists this computer's backups, as the hourly task would
// find them, and leaves nothing anywhere: it only reads. It runs only when
// WHITEHAT_RESTORE_REAL=1. Without administrator rights the folders of other
// accounts cannot be read, and say so.
func TestRealTargets(t *testing.T) {
	if os.Getenv("WHITEHAT_RESTORE_REAL") != "1" {
		t.Skip("set WHITEHAT_RESTORE_REAL=1 to list this computer's backups")
	}
	sys := Local()
	if sys == nil {
		t.Skip("the restore test is not built for this system")
	}
	ts, err := sys.Targets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d backups that can be read back", len(ts))
	for _, x := range ts {
		t.Logf("%s %q folder %q backup %q skip %q", x.Kind, x.Account, x.Folder, x.Backup, x.Skip)
	}
}
