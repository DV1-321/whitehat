package drift

import (
	"testing"

	"whitehat/internal/snapshot"
)

func progs(rows ...[2]string) *snapshot.Snapshot {
	var list []map[string]string
	for _, r := range rows {
		list = append(list, map[string]string{"name": r[0], "version": r[1]})
	}
	return &snapshot.Snapshot{Tables: map[string]snapshot.Table{"programs": {Rows: list}}}
}

func TestStableForms(t *testing.T) {
	// Each side is read with its own snapshot's programs, as Compare does.
	before := newNorm(progs([2]string{"Microsoft.SecHealthUI", "1000.29680.1000.0"}, [2]string{"Microsoft OneDrive", "26.212.1029.0006"}, [2]string{"Claude", "18.57950.1"}))
	after := newNorm(progs([2]string{"Microsoft.SecHealthUI", "1000.29700.1004.0"}, [2]string{"Microsoft OneDrive", "26.213.1101.0009"}, [2]string{"Claude", "19.9903.0"}))
	for _, c := range []struct {
		fn   func(n *norm, s string) string
		a, b string
		same bool
	}{
		// A Store app's rule name, before and after the app updated.
		{(*norm).name, "@{Microsoft.SecHealthUI_1000.29680.1000.0_x64__8wekyb3d8bbwe?ms-resource://Microsoft.SecHealthUI/resources/PackageDisplayName}",
			"@{Microsoft.SecHealthUI_1000.29700.1004.0_x64__8wekyb3d8bbwe?ms-resource://Microsoft.SecHealthUI/resources/PackageDisplayName}", true},
		// A rule that copies the name with a version nobody installed.
		{(*norm).name, "@{Microsoft.SecHealthUI_1000.29680.1000.0_x64__8wekyb3d8bbwe?ms-resource://a}", "@{Microsoft.SecHealthUI_9.9.9.9_x64__8wekyb3d8bbwe?ms-resource://a}", false},
		{(*norm).name, "@{Microsoft.SecHealthUI_1000.29680.1000.0_x64__8wekyb3d8bbwe?ms-resource://a}", "@{Microsoft.WindowsAlarms_1000.29700.1004.0_x64__8wekyb3d8bbwe?ms-resource://a}", false},
		{(*norm).path, `C:\Program Files\WindowsApps\MSTeams_26304.1215.5447.8183_x64__8wekyb3d8bbwe\ms-teams.exe`,
			`C:\Program Files\WindowsApps\MSTeams_26401.100.5500.1_x64__8wekyb3d8bbwe\ms-teams.exe`, true},
		// Folders named by a version, or ending in one, where only an
		// administrator can write.
		{(*norm).path, `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.4370.61\msedgewebview2.exe`,
			`C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.4410.12\msedgewebview2.exe`, true},
		{(*norm).path, `C:\Program Files\Microsoft OneDrive\26.212.1029.0006\OneDriveLauncher.exe`, `C:\PROGRAM FILES\Microsoft OneDrive\26.230.1201.0001\OneDriveLauncher.exe`, true},
		{(*norm).path, `C:\Program Files\Java\jdk-17.0.21\bin\java.exe`, `C:\Program Files\Java\jdk-21.0.13\bin\java.exe`, true},
		// In a user's own folder: only the version the snapshot says is
		// installed, under a folder that names the program.
		{(*norm).path, `C:\Users\me\AppData\Local\Microsoft\OneDrive\26.212.1029.0006\OneDriveLauncher.exe`,
			`C:\Users\me\AppData\Local\Microsoft\OneDrive\26.213.1101.0009\OneDriveLauncher.exe`, true},
		{(*norm).path, `C:\Users\me\AppData\Local\Microsoft\OneDrive\26.212.1029.0006\OneDriveLauncher.exe`,
			`C:\Users\me\AppData\Local\Microsoft\OneDrive\99.1.1.1\OneDriveLauncher.exe`, false},
		{(*norm).path, `C:\Users\me\AppData\Local\AnthropicClaude\app-18.57950.1\claude.exe`, `C:\Users\me\AppData\Local\AnthropicClaude\app-19.9903.0\claude.exe`, true},
		{(*norm).path, `C:\Users\me\AppData\Local\AnthropicClaude\app-18.57950.1\claude.exe`, `C:\Users\me\AppData\Local\AnthropicClaude\app-19.9904.0\claude.exe`, false},
		{(*norm).path, `C:\users\me\.lmstudio\extensions\frameworks\lmlink-connector-win-x86_64-avx2-0.2.3\lmlink-connector.exe`,
			`C:\users\me\.lmstudio\extensions\frameworks\lmlink-connector-win-x86_64-avx2-0.2.4\lmlink-connector.exe`, false},
		// What must still differ: another folder, another program, a file
		// name with a version, a share on another computer.
		{(*norm).path, `C:\Program Files\App\1.2.3\app.exe`, `C:\Users\me\AppData\Local\Temp\1.2.3\app.exe`, false},
		{(*norm).path, `C:\Program Files\App\1.2.3\app.exe`, `C:\Program Files\App\1.2.3\other.exe`, false},
		{(*norm).path, `C:\Program Files\App\app-1.2.3.exe`, `C:\Program Files\App\app-1.2.4.exe`, false},
		{(*norm).path, `\\10.0.0.5\share\run.exe`, `\\10.0.0.6\share\run.exe`, false},
		{(*norm).path, `powershell.exe`, `pwsh.exe`, false},
		{(*norm).path, `/opt/App/run`, `/opt/app/run`, false},
	} {
		if got := c.fn(before, c.a) == c.fn(after, c.b); got != c.same {
			t.Errorf("%q vs %q: same=%v, want %v (%q, %q)", c.a, c.b, got, c.same, c.fn(before, c.a), c.fn(after, c.b))
		}
	}
	// Windows' SoftLanding tasks made again with a new GUID; nowhere else.
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{`\SoftLanding\S-1-5-21-1\ActionCenterDeferralTask-{fad3bb9b-ac3f-45db-9394-67a9e0db7424}`, `\SoftLanding\S-1-5-21-1\ActionCenterDeferralTask-{c5e52d48-107f-4bb5-93c6-78318eb3bb55}`, true},
		{`\SoftLanding\S-1-5-21-1\ActionCenterDeferralTask-{fad3bb9b-ac3f-45db-9394-67a9e0db7424}`, `\SoftLanding\S-1-5-21-1\Other-{c5e52d48-107f-4bb5-93c6-78318eb3bb55}`, false},
		{`\Updater-{fad3bb9b-ac3f-45db-9394-67a9e0db7424}`, `\Updater-{c5e52d48-107f-4bb5-93c6-78318eb3bb55}`, false},
	} {
		if got := taskPath(c.a) == taskPath(c.b); got != c.same {
			t.Errorf("%q vs %q: same=%v, want %v", c.a, c.b, got, c.same)
		}
	}
	// A share's host name and the file name are kept.
	if got := after.path(`\\srv\share\9.9.9\x.exe`); got != `\\srv\share\9.9.9\x.exe` {
		t.Errorf("a share: %q", got)
	}
	if got := after.path(`C:/Program Files/App/2.0.1/bin/Run.exe`); got != `c:\program files\app\*\bin\run.exe` {
		t.Errorf("forward slashes: %q", got)
	}
}

func TestListenPlace(t *testing.T) {
	s := &snapshot.Snapshot{Tables: map[string]snapshot.Table{"interface_addresses": {Rows: []map[string]string{
		{"interface": "74", "address": "172.17.192.1", "friendly_name": "vEthernet (Default Switch)"},
		{"interface": "41", "address": "fe80::627d:dd82:907c:409b", "friendly_name": "vEthernet (WSL (Hyper-V firewall))"},
		{"interface": "9", "address": "fe80::1", "friendly_name": "Tailscale"},
		{"interface": "3", "address": "fe80::1", "friendly_name": "Local Area Connection"},
		{"interface": "eth0", "address": "192.168.1.20"},
	}}}}
	names := InterfaceNames(s)
	for addr, want := range map[string]string{
		"172.17.192.1":                 "adapter vEthernet (Default Switch) (private 172.16/12)",
		"FE80::627D:DD82:907C:409B%41": "adapter vEthernet (WSL (Hyper-V firewall)) (link-local)",
		"fe80::1%9":                    "adapter Local Area Connection + Tailscale (link-local)",
		"192.168.1.20":                 "adapter eth0 (private 192.168/16)",
		"0.0.0.0":                      "0.0.0.0",
		"::":                           "::",
		"10.9.9.9":                     "10.9.9.9",
	} {
		if got := listenPlace(addr, names); got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
	// The Default Switch at its next address is the same place; the same name
	// on the home network is not.
	moved := InterfaceNames(&snapshot.Snapshot{Tables: map[string]snapshot.Table{"interface_addresses": {Rows: []map[string]string{
		{"address": "172.29.112.1", "friendly_name": "vEthernet (Default Switch)"},
		{"address": "192.168.1.16", "friendly_name": "vEthernet (Default Switch)"},
	}}}})
	if listenPlace("172.29.112.1", moved) != listenPlace("172.17.192.1", names) {
		t.Error("a new address of the same internal adapter is a different place")
	}
	if listenPlace("192.168.1.16", moved) == listenPlace("172.17.192.1", names) {
		t.Error("an adapter that now faces the home network is the same place")
	}
}
