package collect

import "testing"

// What osquery, apt and a phone print is read line by line: a name that is
// taken is one, and no line count is past its limit.
func FuzzOutput(f *testing.F) {
	for _, s := range []string{
		`[{"port":"22","n":3,"x":null,"y":[1]}]`,
		"Inst libssl3 [3.0.1-1] (3.0.2-1 Debian-Security:12/stable-security [amd64])\n",
		"package:org.example.app versionCode:42 installer=com.android.vending\npackage:x\n",
		"Enabled Device Admins (User 0, provisioningState: 0):\n  com.example.admin/.Receiver:\nOther\n",
		"List of devices attached\nR5CX device usb:1-1 product:x\n192.168.1.9:5555 offline\n",
		"[ro.build.version.release]: [16]\n[x]: [\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if rows, err := parseRows([]byte(s)); err != nil && rows != nil {
			t.Fatal("rows came with an error")
		}
		for _, r := range ParseAptSimulation(s) {
			if r["package"] == "" || r["candidate"] == "" {
				t.Fatalf("an update without a name or version: %v", r)
			}
		}
		for _, r := range parsePackages(s) {
			if !packageRe.MatchString(r["name"]) || r["installer"] != "" && !packageRe.MatchString(r["installer"]) {
				t.Fatalf("app %v", r)
			}
		}
		for _, r := range parseDeviceAdmins(s) {
			if !packageRe.MatchString(r["package"]) {
				t.Fatalf("admin %v", r)
			}
		}
		for _, r := range parseAppOps(s) {
			if !packageRe.MatchString(r["package"]) {
				t.Fatalf("package %v", r)
			}
		}
		for _, d := range parseDevices(s) {
			if !serialRe.MatchString(d.serial) {
				t.Fatalf("device %+v", d)
			}
		}
		parseProps(s)
	})
}

func FuzzCompareDotted(f *testing.F) {
	f.Add("5.23.1", "5.9")
	f.Add("0.3.64-dev", "0.3.64")
	f.Fuzz(func(t *testing.T, a, b string) {
		if compareDotted(a, a) != 0 || compareDotted(a, b) != -compareDotted(b, a) {
			t.Fatalf("%q and %q", a, b)
		}
	})
}
