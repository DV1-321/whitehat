package assess

import (
	"strings"
	"testing"
	"time"

	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
)

// The .NET Framework fix comes as an update of its own that does not change
// the Windows build, so it is looked for in the list of installed updates.

const (
	net481 = "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11 version 24H2"
	net48  = "Microsoft .NET Framework 3.5 AND 4.8 on Windows 11 version 24H2"
)

// dotnetFeeds adds to the lab's Microsoft releases (2026-Oct and 2026-Nov) a
// December one with an exploited .NET Framework fix and an August one with an
// older .NET Framework update. more is put in front, as a newer release.
func dotnetFeeds(t *testing.T, more ...*feeds.MSRCDoc) *feeds.Data {
	t.Helper()
	dec := &feeds.MSRCDoc{
		ID: "2026-Dec", Title: "December 2026 Security Updates", Released: "2026-12-08T08:00:00Z",
		Products: map[string]string{
			"n1": net481,
			"n2": net48,
			// Not a .NET Framework product, though the name contains one.
			"d1": "Microsoft Dynamics 365 (on-premises) on Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11 version 24H2",
		},
		Vulns: []feeds.MSRCVuln{
			{CVE: "CVE-2026-142748", Title: ".NET Framework Remote Code Execution Vulnerability", Exploited: true, Severity: "Critical", Fixes: []feeds.MSRCFix{
				{KB: "5099102", URL: "https://catalog.example/KB5099102", SubType: "Security Update", ProductIDs: []string{"n1"}, FixedBuilds: []string{"2.0.50727.9192", "4.8.9366.0"}},
				{KB: "5099110", URL: "https://catalog.example/KB5099110", SubType: "Security Update", ProductIDs: []string{"n2"}, FixedBuilds: []string{"2.0.50727.9192", "4.8.4800.0"}},
				{KB: "5099199", SubType: "Security Update", ProductIDs: []string{"d1"}, FixedBuilds: []string{"9.1.0.1"}},
			}},
			// Only in the 4.8.1 package.
			{CVE: "CVE-2026-142749", Title: ".NET Framework Denial of Service Vulnerability", Severity: "Important", Fixes: []feeds.MSRCFix{
				{KB: "5099102", SubType: "Security Update", ProductIDs: []string{"n1"}, FixedBuilds: []string{"4.8.9366.0"}},
			}},
		},
	}
	aug := &feeds.MSRCDoc{
		ID: "2026-Aug", Title: "August 2026 Security Updates", Released: "2026-08-11T07:00:00Z",
		Products: map[string]string{"n1": net481},
		Vulns: []feeds.MSRCVuln{
			{CVE: "CVE-2026-100001", Title: ".NET Framework Spoofing Vulnerability", Severity: "Important", Fixes: []feeds.MSRCFix{
				{KB: "5099101", SubType: "Security Update", ProductIDs: []string{"n1"}, FixedBuilds: []string{"2.0.50727.9188", "3.0.30729.9171", "4.8.9363.0"}},
			}},
		},
	}
	fd := fixtureFeeds(t)
	fd.MSRC = append(append(append([]*feeds.MSRCDoc{}, more...), append([]*feeds.MSRCDoc{dec}, fd.MSRC...)...), aug)
	return fd
}

func withPatches(rows ...map[string]string) func(map[string]*snapshot.Snapshot) {
	return func(m map[string]*snapshot.Snapshot) { setRows(m["winbox"], "patches", rows) }
}

func patch(kb, desc, on string) map[string]string {
	return map[string]string{"hotfix_id": kb, "description": desc, "installed_on": on}
}

const dotnetKey = "windows/winbox/dotnet"

func TestDotNetUpdateMissing(t *testing.T) {
	// Only the Windows update is installed: every .NET fix is missing, and
	// the update named is the newest one for the 4.8.1 package.
	r := runWith(t, dotnetFeeds(t), withPatches(patch("KB5099001", "Security Update", "10/20/2026")))
	f := find(t, r, dotnetKey)
	if f.Severity != "critical" || f.Category != "windows-updates" || f.Facts["kb"] != "KB5099102" || f.Facts["product"] != net481 || f.Facts["installed"] != "none" {
		t.Errorf("finding: %s %s %v", f.Severity, f.Category, f.Facts)
	}
	if f.Title != "winbox is missing Microsoft's 2026-Dec .NET Framework security update (KB5099102)" {
		t.Errorf("title: %s", f.Title)
	}
	if strings.Join(f.CVEs, ",") != "CVE-2026-100001,CVE-2026-142748,CVE-2026-142749" {
		t.Errorf("CVEs: %v", f.CVEs)
	}
	for _, want := range []string{"Already exploited in the wild", "CVE-2026-142748", "None of the .NET Framework updates", "KB5099102 for " + net481 + ", or KB5099110 for " + net48} {
		if !strings.Contains(f.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, f.Detail)
		}
	}
	if strings.Contains(f.Detail+f.Recommendation, "5099199") {
		t.Errorf("a Dynamics 365 update was taken for a .NET Framework one: %s", f.Detail)
	}
	if !strings.Contains(f.Recommendation, "install the .NET Framework update KB5099102") || !strings.Contains(f.Recommendation, "https://catalog.example/KB5099102") {
		t.Errorf("recommendation: %s", f.Recommendation)
	}
	if c := checkOf(t, r, "winbox", ".NET Framework updates"); c.Status != "fail" {
		t.Errorf("check: %+v", c)
	}
	if !strings.Contains(strings.Join(r.Coverage, "\n"), "does not read which .NET Framework 4.x is installed") {
		t.Errorf("coverage does not say what is not read: %q", r.Coverage)
	}
	// The Windows update finding is still there, apart from this one.
	find(t, r, "windows/winbox/updates")
}

func TestDotNetUpdateInstalled(t *testing.T) {
	// The December update itself.
	r := runWith(t, dotnetFeeds(t), withPatches(patch("KB5099001", "Security Update", "10/20/2026"), patch("KB5099102", "Update", "12/9/2026")))
	absent(t, r, dotnetKey)
	if c := checkOf(t, r, "winbox", ".NET Framework updates"); c.Status != "pass" || !strings.Contains(c.Note, "through 2026-Dec") || !strings.Contains(c.Note, "KB5099102") {
		t.Errorf("check: %+v", c)
	}

	// A later one, from a newer release, counts for the December one: the
	// list of installed updates keeps only the newest .NET Framework update.
	jan := &feeds.MSRCDoc{
		ID: "2027-Jan", Title: "January 2027 Security Updates", Released: "2027-01-12T08:00:00Z",
		Products: map[string]string{"x": net481},
		Vulns: []feeds.MSRCVuln{{CVE: "CVE-2027-000001", Severity: "Important", Fixes: []feeds.MSRCFix{
			{KB: "5099103", SubType: "Security Update", ProductIDs: []string{"x"}, FixedBuilds: []string{"2.0.50727.9195", "4.8.9370.0"}},
		}}},
	}
	r = runWith(t, dotnetFeeds(t, jan), withPatches(patch("KB5099001", "Security Update", "10/20/2026"), patch("KB5099103", "Update", "1/13/2027")))
	absent(t, r, dotnetKey)

	// The update for the 4.8 package, on a computer that has that one: a fix
	// only the 4.8.1 package needs is not asked for.
	r = runWith(t, dotnetFeeds(t), withPatches(patch("KB5099001", "Security Update", "10/20/2026"), patch("KB5099110", "Update", "12/9/2026")))
	absent(t, r, dotnetKey)
}

func TestDotNetOlderUpdateInstalled(t *testing.T) {
	r := runWith(t, dotnetFeeds(t), withPatches(patch("KB5099001", "Security Update", "10/20/2026"), patch("KB5099101", "Update", "8/12/2026")))
	f := find(t, r, dotnetKey)
	// August's own fix is in; December's are not.
	if strings.Join(f.CVEs, ",") != "CVE-2026-142748,CVE-2026-142749" || f.Facts["installed"] != "KB5099101" || f.Facts["kb"] != "KB5099102" {
		t.Errorf("CVEs %v, facts %v", f.CVEs, f.Facts)
	}
	if !strings.Contains(f.Detail, "Installed .NET Framework updates of these releases: KB5099101, but not KB5099102 or a later one for "+net481) {
		t.Errorf("detail: %s", f.Detail)
	}
	// The computer has the 4.8.1 package, so the 4.8 one is not offered.
	if strings.Contains(f.Detail, "KB5099110") {
		t.Errorf("the update of a package the computer does not have is named: %s", f.Detail)
	}
}

func TestDotNetWithoutUpdateList(t *testing.T) {
	r := runWith(t, dotnetFeeds(t), withPatches())
	absent(t, r, dotnetKey)
	if c := checkOf(t, r, "winbox", ".NET Framework updates"); c.Status != "skip" {
		t.Errorf("check: %+v", c)
	}
	if !strings.Contains(strings.Join(r.Coverage, "\n"), ".NET Framework updates on winbox were not checked: the inventory has no list of installed updates.") {
		t.Errorf("coverage: %q", r.Coverage)
	}
}

func TestDotNetPausedAndUnknownUpdate(t *testing.T) {
	r := runWith(t, dotnetFeeds(t), func(m map[string]*snapshot.Snapshot) {
		s := m["winbox"]
		setRows(s, "patches", []map[string]string{
			patch("KB5099001", "Security Update", "10/20/2026"),
			patch("KB5140000", "Update", "12/20/2026"), // after the December release: perhaps a preview
			patch("KB5140001", "Update", "11/1/2026"),  // before it
		})
		setRows(s, "windows_update_pause", []map[string]string{
			{"key": `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings`, "name": "PauseUpdatesExpiryTime", "data": s.CollectedAt.Add(20 * 24 * time.Hour).Format(time.RFC3339)},
		})
	})
	f := find(t, r, dotnetKey)
	if !strings.Contains(f.Detail, "paused on winbox until") || !strings.HasPrefix(f.Recommendation, "On winbox, open Settings, Windows Update and choose Resume updates.") || f.Facts["paused_until"] == "" {
		t.Errorf("pause not said: %s / %s", f.Detail, f.Recommendation)
	}
	if !strings.Contains(f.Detail, "not named in its security releases: KB5140000 (2026-12-20).") || strings.Contains(f.Detail, "KB5140001") {
		t.Errorf("unknown update: %s", f.Detail)
	}
}

func TestSameOrNewer(t *testing.T) {
	cases := []struct {
		have, need []string
		want       bool
	}{
		// December's 3.5 update names no 3.0 file; it is still newer than October's.
		{[]string{"2.0.50727.9192"}, []string{"2.0.50727.9188", "3.0.30729.9171"}, true},
		{[]string{"2.0.50727.9188", "3.0.30729.9171"}, []string{"2.0.50727.9192"}, false},
		{[]string{"2.0.50727.9192", "4.8.10011.0"}, []string{"2.0.50727.9192", "4.8.10011.0"}, true},
		{[]string{"2.0.50727.9195", "4.8.10008.0"}, []string{"2.0.50727.9192", "4.8.10011.0"}, false},
		// No line in common: not comparable.
		{[]string{"4.8.9366.0"}, []string{"2.0.50727.9188"}, false},
		{nil, []string{"4.8.9366.0"}, false},
	}
	for _, c := range cases {
		if got := sameOrNewer(c.have, c.need); got != c.want {
			t.Errorf("sameOrNewer(%v, %v) = %v, want %v", c.have, c.need, got, c.want)
		}
	}
}

func TestDotNetProducts(t *testing.T) {
	d := &feeds.MSRCDoc{Products: map[string]string{
		"a": "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11 version 26H2",
		"b": "Microsoft .NET Framework 4.8.1 on Windows 11 version 26H1",
		"c": "Microsoft Dynamics 365 (on-premises) on Microsoft .NET Framework 4.8.1 on Windows 11 version 26H2",
		"d": "Windows 11 Version 26H2 for x64-based Systems",
		"e": "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022",
	}}
	got := dotnetProducts(d, "Windows 11 version 26H2")
	if len(got) != 1 || got["a"] == "" {
		t.Errorf("26H2: %v", got)
	}
	if got := dotnetProducts(d, "Windows Server 2022"); len(got) != 1 || got["e"] == "" {
		t.Errorf("Server 2022: %v", got)
	}
}
