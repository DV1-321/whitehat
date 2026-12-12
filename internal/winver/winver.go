// Package winver maps a Windows host to the product name Microsoft uses in its
// security releases, and compares build numbers.
package winver

import (
	"fmt"
	"strconv"
	"strings"
)

// Host is what the collector knows about a Windows installation.
type Host struct {
	Caption          string // os_version.name, e.g. "Microsoft Windows 11 Pro"
	Build            int    // os_version.build, e.g. 26100
	UBR              int    // update build revision, e.g. 4652
	DisplayVersion   string // registry DisplayVersion, e.g. "24H2"
	Arch             string // os_version.arch, e.g. "64-bit"
	InstallationType string // registry InstallationType: Client, Server, Server Core
}

// FullBuild is the build in Microsoft's FixedBuild form, e.g. 10.0.26100.4652.
func (h Host) FullBuild() string { return fmt.Sprintf("10.0.%d.%d", h.Build, h.UBR) }

func (h Host) archSuffix() string {
	a := strings.ToLower(h.Arch)
	switch {
	case strings.Contains(a, "arm"):
		return "for ARM64-based Systems"
	case strings.Contains(a, "64"):
		return "for x64-based Systems"
	}
	return "for 32-bit Systems"
}

var serverByBuild = map[int]string{
	14393: "Windows Server 2016",
	17763: "Windows Server 2019",
	20348: "Windows Server 2022",
	25398: "Windows Server 2022, 23H2 Edition",
	26100: "Windows Server 2025",
}

// Product returns the name Microsoft uses for this installation in its
// monthly security releases.
func (h Host) Product() (string, error) {
	it := strings.ToLower(h.InstallationType)
	if strings.Contains(it, "server") || strings.Contains(strings.ToLower(h.Caption), "server") {
		name, ok := serverByBuild[h.Build]
		if !ok {
			return "", fmt.Errorf("unknown Windows Server build %d", h.Build)
		}
		if strings.Contains(it, "core") {
			name += " (Server Core installation)"
		}
		return name, nil
	}
	if h.Build >= 22000 {
		if h.Build == 22000 {
			return "Windows 11 " + h.archSuffix(), nil
		}
		if h.DisplayVersion == "" {
			return "", fmt.Errorf("Windows 11 build %d without a DisplayVersion", h.Build)
		}
		return "Windows 11 Version " + h.DisplayVersion + " " + h.archSuffix(), nil
	}
	if h.Build >= 10240 {
		if h.DisplayVersion == "" {
			return "", fmt.Errorf("Windows 10 build %d without a DisplayVersion", h.Build)
		}
		return "Windows 10 Version " + h.DisplayVersion + " " + h.archSuffix(), nil
	}
	return "", fmt.Errorf("Windows build %d is older than Windows 10", h.Build)
}

// DotNetOS returns the Windows part of the names Microsoft gives the .NET
// Framework in its monthly security releases, as in "Microsoft .NET Framework
// 3.5 AND 4.8.1 on Windows 11 version 26H2": "version" in lower case, no
// architecture, and one name for a server and its Server Core installation.
func (h Host) DotNetOS() (string, error) {
	if strings.Contains(strings.ToLower(h.InstallationType), "server") || strings.Contains(strings.ToLower(h.Caption), "server") {
		name, ok := serverByBuild[h.Build]
		if !ok {
			return "", fmt.Errorf("unknown Windows Server build %d", h.Build)
		}
		return name, nil
	}
	if h.Build >= 22000 {
		if h.Build == 22000 {
			return "Windows 11 version 21H2", nil
		}
		if h.DisplayVersion == "" {
			return "", fmt.Errorf("Windows 11 build %d without a DisplayVersion", h.Build)
		}
		return "Windows 11 version " + h.DisplayVersion, nil
	}
	if h.Build >= 10240 {
		if h.DisplayVersion == "" {
			return "", fmt.Errorf("Windows 10 build %d without a DisplayVersion", h.Build)
		}
		return "Windows 10 version " + h.DisplayVersion, nil
	}
	return "", fmt.Errorf("Windows build %d is older than Windows 10", h.Build)
}

// CompareBuild compares dotted numeric builds such as 10.0.26100.4652.
func CompareBuild(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// SameLine reports whether two builds share major.minor.build, so that their
// revisions can be compared (10.0.26100.x and 10.0.26100.y).
func SameLine(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	if len(pa) < 3 || len(pb) < 3 {
		return false
	}
	return pa[0] == pb[0] && pa[1] == pb[1] && pa[2] == pb[2]
}
