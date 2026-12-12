package winver

import "testing"

func TestProduct(t *testing.T) {
	cases := []struct {
		h    Host
		want string
	}{
		{Host{Caption: "Microsoft Windows 11 Pro", Build: 26100, DisplayVersion: "24H2", Arch: "64-bit", InstallationType: "Client"}, "Windows 11 Version 24H2 for x64-based Systems"},
		{Host{Caption: "Microsoft Windows 11 Pro", Build: 26200, DisplayVersion: "25H2", Arch: "ARM 64-bit Processor", InstallationType: "Client"}, "Windows 11 Version 25H2 for ARM64-based Systems"},
		{Host{Caption: "Microsoft Windows 11 Home", Build: 22000, Arch: "64-bit"}, "Windows 11 for x64-based Systems"},
		{Host{Caption: "Microsoft Windows 10 Pro", Build: 19045, DisplayVersion: "22H2", Arch: "64-bit"}, "Windows 10 Version 22H2 for x64-based Systems"},
		{Host{Caption: "Microsoft Windows 10 Pro", Build: 19045, DisplayVersion: "22H2", Arch: "32-bit"}, "Windows 10 Version 22H2 for 32-bit Systems"},
		{Host{Caption: "Microsoft Windows Server 2022 Standard", Build: 20348, InstallationType: "Server"}, "Windows Server 2022"},
		{Host{Caption: "Microsoft Windows Server 2025 Datacenter", Build: 26100, InstallationType: "Server Core"}, "Windows Server 2025 (Server Core installation)"},
	}
	for _, c := range cases {
		got, err := c.h.Product()
		if err != nil || got != c.want {
			t.Errorf("%+v: got %q, %v; want %q", c.h, got, err, c.want)
		}
	}
	for _, h := range []Host{
		{Caption: "Microsoft Windows 11 Pro", Build: 26100},                             // no DisplayVersion
		{Caption: "Microsoft Windows Server", Build: 99999, InstallationType: "Server"}, // unknown server build
		{Caption: "Microsoft Windows 7", Build: 7601},
	} {
		if p, err := h.Product(); err == nil {
			t.Errorf("%+v: expected an error, got %q", h, p)
		}
	}
}

// The .NET Framework names in Microsoft's releases use a lower-case "version",
// no architecture, and one name for a server and its Server Core installation.
func TestDotNetOS(t *testing.T) {
	cases := []struct {
		h    Host
		want string
	}{
		{Host{Caption: "Microsoft Windows 11 Enterprise", Build: 26300, DisplayVersion: "26H2", Arch: "64-bit", InstallationType: "Client"}, "Windows 11 version 26H2"},
		{Host{Caption: "Microsoft Windows 11 Pro", Build: 26200, DisplayVersion: "25H2", Arch: "ARM 64-bit Processor", InstallationType: "Client"}, "Windows 11 version 25H2"},
		{Host{Caption: "Microsoft Windows 11 Home", Build: 22000, Arch: "64-bit"}, "Windows 11 version 21H2"},
		{Host{Caption: "Microsoft Windows 10 Pro", Build: 19045, DisplayVersion: "22H2", Arch: "32-bit"}, "Windows 10 version 22H2"},
		{Host{Caption: "Microsoft Windows Server 2022 Standard", Build: 20348, InstallationType: "Server Core"}, "Windows Server 2022"},
		{Host{Caption: "Microsoft Windows Server 2025 Datacenter", Build: 26100, InstallationType: "Server"}, "Windows Server 2025"},
	}
	for _, c := range cases {
		got, err := c.h.DotNetOS()
		if err != nil || got != c.want {
			t.Errorf("%+v: got %q, %v; want %q", c.h, got, err, c.want)
		}
	}
	for _, h := range []Host{
		{Caption: "Microsoft Windows 11 Pro", Build: 26100},
		{Caption: "Microsoft Windows Server", Build: 99999, InstallationType: "Server"},
		{Caption: "Microsoft Windows 7", Build: 7601},
	} {
		if p, err := h.DotNetOS(); err == nil {
			t.Errorf("%+v: expected an error, got %q", h, p)
		}
	}
}

func TestBuilds(t *testing.T) {
	if (Host{Build: 26100, UBR: 4652}).FullBuild() != "10.0.26100.4652" {
		t.Error("FullBuild")
	}
	if CompareBuild("10.0.26100.999", "10.0.26100.7100") >= 0 || CompareBuild("10.0.26100.7100", "10.0.26100.7100") != 0 || CompareBuild("10.0.26200.1", "10.0.26100.9999") <= 0 {
		t.Error("CompareBuild compares numbers, not text")
	}
	if !SameLine("10.0.26100.1", "10.0.26100.7100") || SameLine("10.0.26100.1", "10.0.26200.1") || SameLine("10.0", "10.0.26100.1") {
		t.Error("SameLine")
	}
}
