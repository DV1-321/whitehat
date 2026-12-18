package restoretest

import (
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// fhSample is File History's settings as they are found on computers (see
// fhConfig), with made-up names.
const fhSample = `<?xml version="1.0" encoding="UTF-8"?>
<DataProtectionUserConfig>
<UserName>PC-1\pat</UserName>
<FriendlyName>pat</FriendlyName>
<PCName>PC-1</PCName>
<UserId>0f4a2c1e-0000-4000-8000-000000000001</UserId>
<Library><LibraryName>Documents</LibraryName><Folder>C:\Users\pat\Documents</Folder><Folder>C:\Users\Public\Documents</Folder></Library>
<Library><LibraryName>Pictures</LibraryName><Folder>C:\Users\pat\Pictures</Folder></Library>
<UserFolder>C:\Users\pat\Desktop</UserFolder>
<UserFolder>C:\Users\pat\Contacts</UserFolder>
<!-- <LibraryExclude>Music</LibraryExclude> -->
<FolderExclude Hidden="true">C:\Users\pat\Documents\Scratch</FolderExclude>
<LocalCatalogPath1>C:\Users\pat\AppData\Local\Microsoft\Windows\FileHistory\Configuration\Catalog1.edb</LocalCatalogPath1>
<LocalCatalogPath2>C:\Users\pat\AppData\Local\Microsoft\Windows\FileHistory\Configuration\Catalog2.edb</LocalCatalogPath2>
<StagingArea><StagingAreaPath>C:\Users\pat\AppData\Local\Microsoft\Windows\FileHistory\Data</StagingAreaPath><StagingAreaMaximumCapacity>169958420</StagingAreaMaximumCapacity></StagingArea>
<RetentionPolicies><RetentionPolicy><Type>DISABLED</Type><MinimumAge>365</MinimumAge></RetentionPolicy></RetentionPolicies>
<DPFrequency>3600</DPFrequency>
<DPStatus>ENABLED</DPStatus>
<Target>
<TargetName>Backup (E:)</TargetName>
<TargetUrl>E:\</TargetUrl>
<TargetDriveType>REMOVABLE</TargetDriveType>
<TargetConfigPath1>pat\PC-1\Configuration\Config1.xml</TargetConfigPath1>
<TargetConfigPath2>pat\PC-1\Configuration\Config2.xml</TargetConfigPath2>
<TargetCatalogPath1>pat\PC-1\Configuration\Catalog1.edb</TargetCatalogPath1>
<TargetCatalogPath2>pat\PC-1\Configuration\Catalog2.edb</TargetCatalogPath2>
<TargetBackupStorePath>pat\PC-1\Data</TargetBackupStorePath>
<TargetWarningThreshold>98</TargetWarningThreshold>
</Target>
</DataProtectionUserConfig>
`

func utf16Bytes(s string, big bool) []byte {
	u := utf16.Encode([]rune(s))
	out := []byte{0xFF, 0xFE}
	if big {
		out = []byte{0xFE, 0xFF}
	}
	for _, c := range u {
		if big {
			out = append(out, byte(c>>8), byte(c))
		} else {
			out = append(out, byte(c), byte(c>>8))
		}
	}
	return out
}

func TestParseFHConfig(t *testing.T) {
	as16 := strings.Replace(fhSample, `encoding="UTF-8"`, `encoding="UTF-16"`, 1)
	for name, b := range map[string][]byte{
		"utf-8":       []byte(fhSample),
		"utf-8 mark":  append([]byte{0xEF, 0xBB, 0xBF}, fhSample...),
		"utf-16":      utf16Bytes(as16, false),
		"utf-16 big":  utf16Bytes(as16, true),
		"crlf, utf-8": []byte(strings.ReplaceAll(fhSample, "\n", "\r\n")),
	} {
		c, err := parseFHConfig(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.Status != "ENABLED" || c.TargetURL != `E:\` || c.DriveType != "REMOVABLE" || c.StoreRel != `pat\PC-1\Data` ||
			len(c.Included) != 5 || len(c.Excluded) != 1 || c.off() || c.network() {
			t.Errorf("%s: %+v", name, c)
		}
		if got := fhStore(c.TargetURL, c.StoreRel); got != `E:\FileHistory\pat\PC-1\Data` {
			t.Errorf("%s: store %q", name, got)
		}
		if why := c.leftOut(`C:\Users\pat\Documents`); why != "" {
			t.Errorf("%s: %s", name, why)
		}
	}
	for name, s := range map[string]string{
		"another file": `<?xml version="1.0"?><Settings><DPStatus>ENABLED</DPStatus></Settings>`,
		"two tops":     `<DataProtectionUserConfig></DataProtectionUserConfig><DataProtectionUserConfig></DataProtectionUserConfig>`,
		"cut short":    fhSample[:len(fhSample)/2],
		"not xml":      "Config1",
		"empty":        "",
		"odd utf-16":   "\xff\xfe<\x00D",
	} {
		if _, err := parseFHConfig([]byte(s)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	if _, err := parseFHConfig([]byte(strings.Repeat("<a>", 40) + strings.Repeat("</a>", 40))); err == nil {
		t.Error("too deep")
	}
}

// The sample of a computer that copies to a folder on another computer, and
// one where File History was switched off.
func TestFHNetworkAndOff(t *testing.T) {
	s := strings.Replace(fhSample, `<TargetUrl>E:\</TargetUrl>`, `<TargetUrl>\\nas\FileHistory$\</TargetUrl>`, 1)
	s = strings.Replace(s, "REMOVABLE", "REMOTE", 1)
	c, err := parseFHConfig([]byte(s))
	if err != nil || !c.network() {
		t.Errorf("network: %+v %v", c, err)
	}
	c, err = parseFHConfig([]byte(strings.Replace(fhSample, "<DPStatus>ENABLED", "<DPStatus>DISABLED", 1)))
	if err != nil || !c.off() {
		t.Errorf("off: %+v %v", c, err)
	}
}

func TestLeftOut(t *testing.T) {
	docs := `C:\Users\pat\Documents`
	for _, tc := range []struct {
		c    fhConfig
		want string
	}{
		{fhConfig{}, ""}, // the settings do not say: tried
		{fhConfig{Included: []string{`c:\users\PAT\documents\`}}, ""},
		{fhConfig{Included: []string{`C:\Users\pat`}}, ""},
		{fhConfig{Included: []string{`C:\Users\pat\Pictures`, `C:\Users\pat\Documents2`}}, "not set to copy"},
		{fhConfig{Included: []string{docs}, Excluded: []string{docs}}, "set to leave out"},
		{fhConfig{Included: []string{`C:\Users\pat`}, Excluded: []string{`C:\Users`}}, "set to leave out"},
		{fhConfig{Included: []string{docs}, Excluded: []string{docs + `\Scratch`}}, ""},
	} {
		if got := tc.c.leftOut(docs); tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%+v: %q", tc.c, got)
		}
	}
}

func TestFHStore(t *testing.T) {
	for _, tc := range []struct{ url, rel, want string }{
		{`E:\`, `pat\PC-1\Data`, `E:\FileHistory\pat\PC-1\Data`},
		{`E:`, `\pat\PC-1\Data\`, `E:\FileHistory\pat\PC-1\Data`},
		{`e:/`, `pat/PC-1/Data`, `e:\FileHistory\pat\PC-1\Data`},
		{`E:\`, `F:\Backups\pat\PC-1\Data`, `F:\Backups\pat\PC-1\Data`},
		{`\\nas\share\`, `pat\PC-1\Data`, `\\nas\share\FileHistory\pat\PC-1\Data`},
		{`E:\`, `..\..\Windows`, ""},
		{`E:\`, `pat\..\..\x`, ""},
		{`E:\`, `pat\PC-1\Data:stream`, ""},
		{`E:\`, ``, ""},
		{``, `pat\PC-1\Data`, ""},
		{`E`, `pat\PC-1\Data`, ""},
		{`\\?\Volume{0}\`, `pat\PC-1\Data`, ""},
	} {
		if got := fhStore(tc.url, tc.rel); got != tc.want {
			t.Errorf("%q %q: %q", tc.url, tc.rel, got)
		}
	}
	for in, want := range map[string]string{
		`E:\FileHistory\pat\PC-1\Data`: `E:\pat\PC-1\Data`,
		`E:\filehistory\pat`:           `E:\pat`,
		`E:\Other\pat\PC-1\Data`:       "",
		`E:\FileHistory`:               "",
		`relative\FileHistory\x`:       "",
	} {
		if got := fhAlt(in); got != want {
			t.Errorf("alt %q: %q", in, got)
		}
	}
}

func TestMirrorRel(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Users\pat\Documents\` + FileName: `C\Users\pat\Documents`,
		`D:/Users/pat/Documents/` + FileName: `D\Users\pat\Documents`,
		`C:\` + FileName:                     "",
		`\\nas\share\Documents\` + FileName:  "",
		`Users\pat\Documents\` + FileName:    "",
		`C:\Users\..\Windows\` + FileName:    "",
	} {
		if got := mirrorRel(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestCopyTime(t *testing.T) {
	want := time.Date(2026, 12, 18, 10, 15, 0, 0, time.UTC)
	for _, n := range []string{"whitehat restore test (2026_12_18 10_15_00 UTC).txt", "WHITEHAT RESTORE TEST (2026_12_18 10_15_00 UTC).TXT"} {
		if got, ok := copyTime(n); !ok || !got.Equal(want) {
			t.Errorf("%q: %v %v", n, got, ok)
		}
	}
	for _, n := range []string{
		FileName,
		"whitehat restore test (2026_13_40 10_15_00 UTC).txt",
		"whitehat restore test (2026_12_18 10_15_00).txt",
		"whitehat restore test (2026_12_18 10_15_00 UTC) (2).txt",
		"whitehat restore test (2026_12_18 10_15_00 UTC).txt.lnk",
		"old whitehat restore test (2026_12_18 10_15_00 UTC).txt",
		"report (2026_12_18 10_15_00 UTC).txt",
	} {
		if _, ok := copyTime(n); ok {
			t.Errorf("%q read as a copy", n)
		}
	}
}

func TestWinPaths(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Users\pat`:           `C:\Users\pat`,
		`C:/Users//pat/./x/`:     `C:\Users\pat\x`,
		`C:`:                     `C:\`,
		`C:\`:                    `C:\`,
		`\\nas\share`:            `\\nas\share`,
		`\\nas\share\a\b`:        `\\nas\share\a\b`,
		`\\nas`:                  "",
		`C:Users`:                "",
		`Users\pat`:              "",
		`C:\Users\..\Windows`:    "",
		`\\?\C:\Users`:           "",
		`\\.\PhysicalDrive0`:     "",
		`C:\Users\pat:hidden`:    "",
		`\\nas\c:\x`:             "",
		`1:\x`:                   "",
		``:                       "",
		`C:\Users\pat\Documents`: `C:\Users\pat\Documents`,
	} {
		if got := winClean(in); got != want {
			t.Errorf("clean %q: %q", in, got)
		}
	}
	if winDir(`C:\Users\pat`) != `C:\Users` || winDir(`C:\x`) != `C:\` || winBase(`C:\Users\pat`) != "pat" || winHead(`\\nas\share\x`) != `\\nas\share` {
		t.Error("dir, base, head")
	}
	for _, tc := range []struct {
		p, dir string
		want   bool
	}{
		{`C:\Users\pat\Documents`, `C:\Users\pat`, true},
		{`C:\Users\pat`, `c:\users\PAT\`, true},
		{`C:\Users\patrick`, `C:\Users\pat`, false},
		{`C:\Users`, `C:\Users\pat`, false},
		{`C:\Users\pat\x`, `D:\Users\pat`, false},
		{`C:\x`, `C:\`, true},
		{`relative`, `C:\`, false},
	} {
		if within(tc.p, tc.dir) != tc.want {
			t.Errorf("within %q %q", tc.p, tc.dir)
		}
	}
}

func TestParseDestinations(t *testing.T) {
	if ds := parseDestinations("tmutil: No destinations configured.\n"); len(ds) != 0 {
		t.Errorf("none: %+v", ds)
	}
	plugged := "====================================================\nName          : Backup Disk\nKind          : Local\nMount Point   : /Volumes/Backup Disk\nID            : 01234567-89AB-CDEF-0123-456789ABCDEF\n"
	ds := parseDestinations(plugged)
	if len(ds) != 1 || ds[0].Name != "Backup Disk" || ds[0].Kind != "Local" || ds[0].Mount != "/Volumes/Backup Disk" || ds[0].ID == "" || !reachable(ds) {
		t.Errorf("plugged in: %+v", ds)
	}
	away := "====================================================\nName          : Backup Disk\nKind          : Local\nID            : 01234567-89AB-CDEF-0123-456789ABCDEF\n"
	if ds := parseDestinations(away); len(ds) != 1 || reachable(ds) {
		t.Errorf("not plugged in: %+v", ds)
	}
	two := away + "====================================================\nName          : TM\nKind          : Network\nURL           : smb://pat@nas._smb._tcp.local./TM\n> ID          : 89ABCDEF-0123-4567-89AB-CDEF01234567\n"
	ds = parseDestinations(two)
	if len(ds) != 2 || ds[1].URL != "smb://pat@nas._smb._tcp.local./TM" || ds[1].ID != "89ABCDEF-0123-4567-89AB-CDEF01234567" || !reachable(ds) {
		t.Errorf("two: %+v", ds)
	}
	// Without the lines of =, a new name begins a new destination.
	if ds := parseDestinations("Name : A\nKind : Local\nName : B\nKind : Local\r\n"); len(ds) != 2 || ds[1].Name != "B" {
		t.Errorf("no lines: %+v", ds)
	}
}

func TestTimeMachinePaths(t *testing.T) {
	out := "Mounting backups...\n/Volumes/.timemachine/0123ABCD/2026-12-18-101500.backup/2026-12-18-101500.backup\n"
	p := parseLatest(out)
	if p != "/Volumes/.timemachine/0123ABCD/2026-12-18-101500.backup/2026-12-18-101500.backup" {
		t.Fatalf("latest: %q", p)
	}
	if parseLatest("No machine directory found for host.\n") != "" {
		t.Error("an answer without a path")
	}
	loc := time.FixedZone("here", -5*3600)
	want := time.Date(2026, 12, 18, 10, 15, 0, 0, loc)
	for _, in := range []string{
		p,
		"/Volumes/TM/Backups.backupdb/Mac/2026-12-18-101500",
		"/Volumes/TM/Backups.backupdb/Mac/2026-12-18-101500/",
		"/Volumes/TM/2026-12-18-101500.previous",
		"/Volumes/.timemachine/x/com.apple.TimeMachine.2026-12-18-101500.backup",
	} {
		if got, ok := tmBackupTime(in, loc); !ok || !got.Equal(want) {
			t.Errorf("%q: %v %v", in, got, ok)
		}
	}
	for _, in := range []string{"/Volumes/TM/Backups.backupdb/Mac/Latest", "/Volumes/TM/2026-12-18", ""} {
		if _, ok := tmBackupTime(in, loc); ok {
			t.Errorf("%q read as a time", in)
		}
	}
	if !backupFolder("2026-12-18-101500.backup") || backupFolder("Macintosh HD - Data") {
		t.Error("backup folder")
	}
}
