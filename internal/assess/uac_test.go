package assess

import (
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// Security Center says "Poor" for User Account Control when it is asked from
// a session without a desktop. With the registry settings collected, they
// decide; without them (an older snapshot) Security Center's word stands.
func TestUACFromRegistry(t *testing.T) {
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	const key = "windows/winbox/security-center"
	center := func(uac string) []map[string]string {
		return []map[string]string{{"firewall": "Good", "antivirus": "Good", "autoupdate": "Good", "antispyware": "Good",
			"internet_settings": "Good", "windows_security_center_service": "Good", "user_account_control": uac}}
	}
	reg := func(lua, prompt string) []map[string]string {
		return []map[string]string{{"name": "EnableLUA", "data": lua}, {"name": "ConsentPromptBehaviorAdmin", "data": prompt}, {"name": "PromptOnSecureDesktop", "data": "1"}}
	}
	detail := func(uac string, settings []map[string]string) string {
		snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
		if err != nil {
			t.Fatal(err)
		}
		setRows(snaps["winbox"], "security_center", center(uac))
		if settings != nil {
			setRows(snaps["winbox"], "uac_settings", settings)
		}
		for _, f := range Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now}).Findings {
			if f.Key == key {
				return f.Detail
			}
		}
		return ""
	}
	if d := detail("Poor", nil); !strings.Contains(d, "User Account Control") {
		t.Errorf("without the settings, Security Center's verdict must stand: %q", d)
	}
	if d := detail("Poor", reg("1", "5")); d != "" {
		t.Errorf("correct settings were reported: %q", d)
	}
	if d := detail("Poor", []map[string]string{}); d != "" {
		t.Errorf("values that are not set mean Windows' default, which is on: %q", d)
	}
	if d := detail("Good", reg("0", "5")); !strings.Contains(d, "EnableLUA is 0") {
		t.Errorf("User Account Control switched off was not reported: %q", d)
	}
	if d := detail("Poor", reg("1", "0")); !strings.Contains(d, "without being asked") {
		t.Errorf("elevation without a prompt was not reported: %q", d)
	}
}
