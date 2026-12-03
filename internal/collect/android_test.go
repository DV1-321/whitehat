package collect

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const sampleProps = `[gsm.sim.operator.alpha]: [Example Mobile]
[ro.boot.flash.locked]: [1]
[ro.boot.verifiedbootstate]: [green]
[ro.build.tags]: [release-keys]
[ro.build.type]: [user]
[ro.build.version.release]: [16]
[ro.build.version.sdk]: [36]
[ro.build.version.security_patch]: [2026-11-01]
[ro.crypto.state]: [encrypted]
[ro.crypto.type]: [file]
[ro.debuggable]: [0]
[ro.product.manufacturer]: [samsung]
[ro.product.model]: [SM-X000]
[ro.serialno]: [SECRETSERIAL]
[wifi.interface]: [wlan0]
`

const samplePackages = "package:org.example.notes versionCode:42 installer=com.android.vending\r\n" +
	"package:org.example.side versionCode:7 installer=null\n" +
	"package:org.example.file installer=com.google.android.packageinstaller versionCode:3\n" +
	"package:bad name; rm -rf versionCode:1\n" +
	"package:org.example.notes versionCode:42 installer=com.android.vending\n" +
	"something else entirely\n"

const samplePolicy = `Current Device Policy Manager state:
  Enabled Device Admins (User 0, provisioningState: 0):
    org.example.side/.AdminReceiver:
      uid=10301
      testOnlyAdmin=false
    com.google.android.gms/.mdm.receivers.MdmDeviceAdminReceiver:
      uid=10150
  mPasswordOwner=-1

Constants:
    org.example.not/.AnAdmin:
`

func TestAndroidParsers(t *testing.T) {
	props := parseProps(sampleProps)
	got := map[string]string{}
	for _, r := range props {
		got[r["name"]] = r["value"]
	}
	if got["ro.build.version.security_patch"] != "2026-11-01" || got["ro.boot.verifiedbootstate"] != "green" {
		t.Fatalf("props: %v", got)
	}
	for _, k := range []string{"ro.serialno", "gsm.sim.operator.alpha", "wifi.interface"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s was kept; only the allowlist may be", k)
		}
	}

	pk := parsePackages(samplePackages)
	if len(pk) != 3 {
		t.Fatalf("packages: %v", pk)
	}
	by := map[string]map[string]string{}
	for _, r := range pk {
		by[r["name"]] = r
	}
	if by["org.example.notes"]["installer"] != "com.android.vending" || by["org.example.notes"]["version_code"] != "42" {
		t.Errorf("store app: %v", by["org.example.notes"])
	}
	if _, ok := by["org.example.side"]["installer"]; ok {
		t.Errorf("installer=null must be no installer: %v", by["org.example.side"])
	}
	if by["org.example.file"]["installer"] != "com.google.android.packageinstaller" || by["org.example.file"]["version_code"] != "3" {
		t.Errorf("fields in another order: %v", by["org.example.file"])
	}

	ad := parseDeviceAdmins(samplePolicy)
	if len(ad) != 2 || ad[0]["package"] != "org.example.side" || ad[1]["component"] != "com.google.android.gms/.mdm.receivers.MdmDeviceAdminReceiver" {
		t.Fatalf("device admins: %v", ad)
	}

	ops := parseAppOps("org.example.browser\r\nNo operations.\norg.example.files\n; echo hi\n")
	if len(ops) != 2 || ops[0]["package"] != "org.example.browser" {
		t.Fatalf("appops: %v", ops)
	}
}

func TestParseDevices(t *testing.T) {
	d := parseDevices("* daemon started successfully\nList of devices attached\n" +
		"R5ABC123       device usb:1-2 product:x model:SM_X000 device:x transport_id:1\n" +
		"192.0.2.9:5555 unauthorized transport_id:2\n" +
		"adb-R5ABC123-xYz._adb-tls-connect._tcp. offline\n" +
		"OLDPHONE\tdevice\n\n")
	if len(d) != 4 {
		t.Fatalf("%v", d)
	}
	if d[0].state != "device" || d[0].transport != "usb" || d[1].state != "unauthorized" || d[1].transport != "wifi" ||
		d[2].transport != "wifi" || d[3].transport != "usb" {
		t.Fatalf("%+v", d)
	}
}

// fakeAdb answers like a phone. It records every command it was asked.
type fakeAdb struct {
	devices []string // one answer per "adb devices" call; the last repeats
	asked   []string
	fail    map[string]bool
}

func (f *fakeAdb) run(_ context.Context, _ time.Duration, args ...string) (string, error) {
	cmd := strings.Join(args, " ")
	f.asked = append(f.asked, cmd)
	if cmd == "devices -l" {
		out := f.devices[0]
		if len(f.devices) > 1 {
			f.devices = f.devices[1:]
		}
		return out, nil
	}
	sh := strings.TrimPrefix(cmd, "-s R5ABC123 shell ")
	if sh == cmd {
		return "", errors.New("unexpected command: " + cmd)
	}
	if f.fail[sh] {
		return "", errors.New("Unknown command: " + sh)
	}
	switch sh {
	case "getprop":
		return sampleProps, nil
	case "pm list packages -3 -i --show-versioncode":
		return samplePackages, nil
	case "pm list packages -s":
		return "package:com.android.settings\npackage:com.google.android.gms\n", nil
	case "dumpsys device_policy":
		return samplePolicy, nil
	case "appops query-op REQUEST_INSTALL_PACKAGES allow":
		return "org.example.side\n", nil
	case "getenforce":
		return "Enforcing\n", nil
	case "locksettings get-disabled":
		return "false\n", nil
	case "settings get global adb_enabled":
		return "1\n", nil
	case "settings get secure enabled_accessibility_services":
		return "org.example.side/org.example.side.Svc:com.android.settings/.Talk\n", nil
	}
	if strings.HasPrefix(sh, "settings get ") {
		return "null\n", nil
	}
	return "", errors.New("not in the pack: " + sh)
}

func TestCollectAndroid(t *testing.T) {
	const line = "R5ABC123 device usb:1-2 model:SM_X000 transport_id:1\n"
	f := &fakeAdb{devices: []string{"List of devices attached\n\n", "List of devices attached\nR5ABC123 unauthorized usb:1-2\n", "List of devices attached\n" + line},
		fail: map[string]bool{"locksettings get-disabled": true, "appops query-op REQUEST_INSTALL_PACKAGES allow": true}}
	adbPoll = time.Millisecond
	var msgs strings.Builder
	opt := AndroidOptions{Host: "Phone1", Timeout: time.Second, Wait: time.Minute, Version: "test", Stderr: &msgs}
	meta := map[string]string{"path": "adb", "version": "35.0.2", "sha256": "00", "server": "own"}
	s, err := collectAndroid(context.Background(), opt, f.run, meta)
	if err != nil {
		t.Fatal(err)
	}
	if s.Host != "phone1" || s.Platform != Android {
		t.Fatalf("%s %s", s.Host, s.Platform)
	}
	if !strings.Contains(msgs.String(), "connect it by USB") || !strings.Contains(msgs.String(), "tap Allow") {
		t.Errorf("the person was not told what to do:\n%s", msgs.String())
	}
	info := s.First("adb_info")
	if info["transport"] != "usb" || len(info["device_id"]) != 16 || strings.Contains(info["device_id"], "R5ABC") {
		t.Errorf("adb_info: %v", info)
	}
	// Every command asked of the phone is in the pack, word for word.
	allowed := map[string]bool{"devices -l": true}
	for _, c := range AndroidPack {
		allowed["-s R5ABC123 shell "+c.Shell] = true
	}
	for _, a := range f.asked {
		if !allowed[a] {
			t.Errorf("ran a command outside the pack: %s", a)
		}
	}
	if n := len(s.Rows("props")); n != 12 {
		t.Errorf("props rows: %d", n)
	}
	if n := len(s.Rows("packages")); n != 3 {
		t.Errorf("packages rows: %d", n)
	}
	// A table whose only command failed is marked failed.
	if s.Has("install_sources") || !strings.Contains(s.Tables["install_sources"].Error, "Unknown command") {
		t.Errorf("install_sources: %+v", s.Tables["install_sources"])
	}
	// One of two commands failed: the table stands, a warning names the gap.
	if !s.Has("device_state") || len(s.Rows("device_state")) != 1 {
		t.Errorf("device_state: %+v", s.Tables["device_state"])
	}
	if len(s.Warnings) != 1 || !strings.HasPrefix(s.Warnings[0], "android-partial: device_state: locksettings") {
		t.Errorf("warnings: %v", s.Warnings)
	}
	if q := s.Tables["settings"].Query; !strings.Contains(q, "adb shell settings get global adb_enabled; adb shell settings get global adb_wifi_enabled") || s.Tables["settings"].QuerySHA == "" {
		t.Errorf("settings query: %s", q)
	}
}

func TestCollectAndroidRefuses(t *testing.T) {
	two := "List of devices attached\nAAA device usb:1\nBBB device usb:2\n"
	_, err := collectAndroid(context.Background(), AndroidOptions{Host: "p", Wait: time.Minute}, (&fakeAdb{devices: []string{two}}).run, map[string]string{})
	if err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Fatalf("two devices: %v", err)
	}
	if _, err := RunAndroid(context.Background(), AndroidOptions{Host: "p", Serial: "x; reboot"}); err == nil {
		t.Fatal("a serial with a space and a semicolon was accepted")
	}
	if _, err := RunAndroid(context.Background(), AndroidOptions{}); err == nil {
		t.Fatal("no host name was accepted")
	}
}

// Nothing in the pack writes: no command that sets, installs, removes or reboots.
func TestAndroidPackReadsOnly(t *testing.T) {
	for _, c := range AndroidPack {
		for _, bad := range []string{" put ", " set ", "install", "uninstall", "reboot", " rm ", "push", "pull", "grant", "revoke", "clear", "enable", "disable ", ";", "|", "&", ">", "<", "$", "`"} {
			if strings.Contains(" "+c.Shell+" ", bad) && !(bad == "enable" && strings.Contains(c.Shell, "settings get ")) && !(bad == "install" && strings.Contains(c.Shell, "query-op REQUEST_INSTALL_PACKAGES")) {
				t.Errorf("%q contains %q", c.Shell, bad)
			}
		}
		if c.Name == "" && c.parse == nil {
			t.Errorf("%q has no parser", c.Shell)
		}
	}
}
