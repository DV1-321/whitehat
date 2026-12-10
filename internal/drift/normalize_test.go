package drift

import (
	"testing"

	"whitehat/internal/snapshot"
)

func TestStableForms(t *testing.T) {
	for _, c := range []struct {
		fn   func(string) string
		a, b string
		same bool
	}{
		// A Store app's rule name and folder, two versions apart.
		{StableName, "@{Microsoft.SecHealthUI_1000.29700.1004.0_x64__8wekyb3d8bbwe?ms-resource://Microsoft.SecHealthUI/resources/PackageDisplayName}",
			"@{Microsoft.SecHealthUI_1000.29800.1100.0_x64__8wekyb3d8bbwe?ms-resource://Microsoft.SecHealthUI/resources/PackageDisplayName}", true},
		{StableName, "@{Microsoft.SecHealthUI_1000.29700.1004.0_x64__8wekyb3d8bbwe?ms-resource://a}", "@{Microsoft.WindowsAlarms_1000.29700.1004.0_x64__8wekyb3d8bbwe?ms-resource://a}", false},
		{StablePath, `C:\Program Files\WindowsApps\MSTeams_26304.1215.5447.8183_x64__8wekyb3d8bbwe\ms-teams.exe`,
			`C:\Program Files\WindowsApps\MSTeams_26401.100.5500.1_x64__8wekyb3d8bbwe\ms-teams.exe`, true},
		// Folders named by a version, or ending in one.
		{StablePath, `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.4370.61\msedgewebview2.exe`,
			`C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.4410.12\msedgewebview2.exe`, true},
		{StablePath, `C:\Program Files\Microsoft OneDrive\26.213.1101.0009\OneDriveLauncher.exe`, `C:\Program Files\Microsoft OneDrive\26.230.1201.0001\OneDriveLauncher.exe`, true},
		{StablePath, `C:\users\me\.lmstudio\extensions\frameworks\lmlink-connector-win-x86_64-avx2-0.2.3\lmlink-connector.exe`,
			`C:\users\me\.lmstudio\extensions\frameworks\lmlink-connector-win-x86_64-avx2-0.2.4\lmlink-connector.exe`, true},
		// What must still differ: another folder, another program, a file
		// name with a version, a share on another computer, a temporary
		// folder.
		{StablePath, `C:\Program Files\App\1.2.3\app.exe`, `C:\Users\me\AppData\Local\Temp\1.2.3\app.exe`, false},
		{StablePath, `C:\Program Files\App\1.2.3\app.exe`, `C:\Program Files\App\1.2.3\other.exe`, false},
		{StablePath, `C:\Program Files\App\app-1.2.3.exe`, `C:\Program Files\App\app-1.2.4.exe`, false},
		{StablePath, `\\10.0.0.5\share\run.exe`, `\\10.0.0.6\share\run.exe`, false},
		{StablePath, `C:\Program Files\Java\jdk-17.0.21\bin\java.exe`, `C:\Program Files\Java\jdk-21.0.13\bin\java.exe`, true},
		{StablePath, `powershell.exe`, `pwsh.exe`, false},
		// Windows' own tasks that are made again with a new GUID.
		{StableTaskPath, `\SoftLanding\S-1-5-21-1\ActionCenterDeferralTask-{fad3bb9b-ac3f-45db-9394-67a9e0db7424}`,
			`\SoftLanding\S-1-5-21-1\ActionCenterDeferralTask-{c5e52d48-107f-4bb5-93c6-78318eb3bb55}`, true},
		{StableTaskPath, `\SoftLanding\S-1-5-21-1\ActionCenterDeferralTask-{fad3bb9b-ac3f-45db-9394-67a9e0db7424}`,
			`\SoftLanding\S-1-5-21-1\Other-{c5e52d48-107f-4bb5-93c6-78318eb3bb55}`, false},
	} {
		if got := c.fn(c.a) == c.fn(c.b); got != c.same {
			t.Errorf("%q vs %q: same=%v, want %v (%q, %q)", c.a, c.b, got, c.same, c.fn(c.a), c.fn(c.b))
		}
	}
	// Separators and the file name are kept as they were.
	if got := StablePath(`C:/opt/app/2.0.1/bin/run`); got != `C:/opt/app/*/bin/run` {
		t.Errorf("forward slashes: %q", got)
	}
	if got := StablePath(`\\srv\share\9.9.9\x.exe`); got != `\\srv\share\*\x.exe` {
		t.Errorf("a share: %q", got)
	}
}

func TestListenPlace(t *testing.T) {
	s := &snapshot.Snapshot{Tables: map[string]snapshot.Table{"interface_addresses": {Rows: []map[string]string{
		{"interface": "74", "address": "172.17.192.1", "friendly_name": "vEthernet (Default Switch)"},
		{"interface": "41", "address": "fe80::627d:dd82:907c:409b", "friendly_name": "vEthernet (WSL (Hyper-V firewall))"},
		{"interface": "eth0", "address": "192.168.1.20"},
	}}}}
	names := InterfaceNames(s)
	for addr, want := range map[string]string{
		"172.17.192.1":                 "adapter vEthernet (Default Switch)",
		"FE80::627D:DD82:907C:409B%41": "adapter vEthernet (WSL (Hyper-V firewall))",
		"192.168.1.20":                 "adapter eth0",
		"0.0.0.0":                      "0.0.0.0",
		"::":                           "::",
		"10.9.9.9":                     "10.9.9.9",
	} {
		if got := listenPlace(addr, names); got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
}
