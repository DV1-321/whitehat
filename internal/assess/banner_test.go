package assess

import (
	"path/filepath"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// A Windows host with no sign-in notice gets an informational finding; one
// with notice text does not; a snapshot without the table is not judged.
func TestSignInNotice(t *testing.T) {
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	const key = "banner/winbox"
	has := func(rows []map[string]string, set bool) bool {
		snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
		if err != nil {
			t.Fatal(err)
		}
		if set {
			setRows(snaps["winbox"], "login_banner", rows)
		}
		for _, f := range Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now}).Findings {
			if f.Key == key {
				if f.Severity != "info" {
					t.Errorf("severity = %s, want info", f.Severity)
				}
				return true
			}
		}
		return false
	}
	if has(nil, false) {
		t.Error("a snapshot without the login_banner table must not be judged")
	}
	if !has([]map[string]string{{"name": "legalnoticecaption", "data": ""}, {"name": "legalnoticetext", "data": "  "}}, true) {
		t.Error("an empty notice should be reported")
	}
	if !has([]map[string]string{}, true) {
		t.Error("a missing notice should be reported")
	}
	if has([]map[string]string{{"name": "LegalNoticeText", "data": "Private system."}}, true) {
		t.Error("a host with notice text must not be reported")
	}
}
