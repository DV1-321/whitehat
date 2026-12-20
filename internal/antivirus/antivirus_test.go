package antivirus

import (
	"strings"
	"testing"
)

func TestFind(t *testing.T) {
	for name, want := range map[string]string{
		"Malwarebytes":                 "Malwarebytes",
		"Microsoft Defender Antivirus": "Microsoft Defender",
		"Windows Defender":             "Microsoft Defender",
		"Norton 360":                   "Norton",
		"AVG AntiVirus FREE":           "AVG",
		"ESET Security":                "ESET",
		"Bitdefender Antivirus":        "Bitdefender",
		"WithSecure Elements Agent":    "F-Secure",
		"Sentinel Agent":               "SentinelOne",
	} {
		p, ok := Find(name)
		if !ok || p.Name != want {
			t.Errorf("Find(%q) = %q, %v; want %q", name, p.Name, ok, want)
		}
	}
	// Whole words only: a name that merely holds the letters is not one.
	for _, name := range []string{"Preset Manager", "Navigator", "Savage Tools", "Windows Firewall", ""} {
		if p, ok := Find(name); ok {
			t.Errorf("Find(%q) = %q; want none", name, p.Name)
		}
	}
}

func TestFindBundleAndPackage(t *testing.T) {
	if p, ok := FindBundle("com.malwarebytes.mbam.frontend.application"); !ok || p.Name != "Malwarebytes" {
		t.Errorf("bundle: %q %v", p.Name, ok)
	}
	if _, ok := FindBundle("com.microsoft.edgemac"); ok {
		t.Error("Edge taken for an antivirus")
	}
	if p, ok := FindPackage("clamav-daemon"); !ok || p.Name != "ClamAV" {
		t.Errorf("package: %q %v", p.Name, ok)
	}
	if _, ok := FindPackage("clamav-doc"); ok {
		t.Error("a documentation package taken for the antivirus")
	}
}

func TestAdvice(t *testing.T) {
	if a := Advice("Malwarebytes"); !strings.Contains(a, "Real-Time Protection") {
		t.Errorf("Malwarebytes: %q", a)
	}
	if a := Advice("CrowdStrike Falcon Sensor"); !strings.HasPrefix(a, "ask whoever looks after") {
		t.Errorf("managed: %q", a)
	}
	if a := Advice("AVG Internet Security"); a != "open AVG and check that its real-time protection is on" {
		t.Errorf("known without a path: %q", a)
	}
	if a := Advice("Contoso Shield"); a != "open Contoso Shield and check that its real-time protection is on" {
		t.Errorf("unknown: %q", a)
	}
}

func TestTestFileTests(t *testing.T) {
	for _, c := range []struct {
		on   []string
		want bool
	}{
		{nil, true},
		{[]string{"Microsoft Defender Antivirus"}, true},
		{[]string{"Malwarebytes"}, false},
		{[]string{"Malwarebytes", "Malwarebytes"}, false},
		{[]string{"Malwarebytes", "Microsoft Defender Antivirus"}, true},
		{[]string{"Contoso Shield"}, true},
	} {
		ok, why := TestFileTests(c.on)
		if ok != c.want {
			t.Errorf("%v: %v (%s)", c.on, ok, why)
		}
		if !ok && !strings.HasPrefix(why, "Malwarebytes, the antivirus that is on here,") {
			t.Errorf("%v: why %q", c.on, why)
		}
	}
}
