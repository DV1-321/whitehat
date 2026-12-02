package assess

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// A missing update on a host where Windows Update is paused says so, and tells
// the owner to resume updates first. A pause that already ended is not
// mentioned.
func TestPausedWindowsUpdate(t *testing.T) {
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	const key = "windows/winbox/updates"
	for name, tc := range map[string]struct {
		offset time.Duration
		want   bool
	}{
		"still paused": {20 * 24 * time.Hour, true},
		"pause ended":  {-24 * time.Hour, false},
	} {
		snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
		if err != nil {
			t.Fatal(err)
		}
		s := snaps["winbox"]
		until := s.CollectedAt.Add(tc.offset)
		setRows(s, "windows_update_pause", []map[string]string{
			{"key": `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings`, "name": "PauseUpdatesExpiryTime", "data": until.Format(time.RFC3339)},
			{"key": `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings`, "name": "PauseQualityUpdatesEndTime", "data": "not a date"},
		})
		f := find(t, Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now}), key)
		day := until.Format("2006-01-02")
		got := strings.Contains(f.Detail, "paused on winbox until "+day) &&
			strings.HasPrefix(f.Recommendation, "On winbox, open Settings") &&
			f.Facts["paused_until"] == day
		if got != tc.want {
			t.Errorf("%s: paused reported = %v, want %v\ndetail: %s\nrecommendation: %s", name, got, tc.want, f.Detail, f.Recommendation)
		}
		if !tc.want && strings.Contains(f.Detail+f.Recommendation, "paused") {
			t.Errorf("%s: an ended pause was mentioned: %s", name, f.Detail)
		}
	}
}
