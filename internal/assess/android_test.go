package assess

import (
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

type rowset = []map[string]string

func kvRows(pairs ...string) rowset {
	var out rowset
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, map[string]string{"name": pairs[i], "value": pairs[i+1]})
	}
	return out
}

func phoneSnap(over map[string]rowset) *snapshot.Snapshot {
	tables := map[string]rowset{
		"adb_info": {{"version": "35.0.2", "transport": "usb", "server": "own"}},
		"props": kvRows("ro.build.version.release", "16", "ro.build.version.security_patch", "2026-11-01",
			"ro.boot.verifiedbootstate", "green", "ro.boot.flash.locked", "1", "ro.build.type", "user", "ro.build.tags", "release-keys",
			"ro.debuggable", "0", "ro.crypto.state", "encrypted", "ro.crypto.type", "file", "ro.product.manufacturer", "samsung", "ro.product.model", "SM-X000"),
		"settings": kvRows("global/adb_enabled", "1", "global/adb_wifi_enabled", "0", "global/package_verifier_user_consent", "1",
			"secure/enabled_accessibility_services", "com.android.settings/.Talk", "secure/enabled_notification_listeners", "org.example.watch/.L"),
		"device_state":    kvRows("selinux", "Enforcing", "lock_disabled", "false"),
		"packages":        {{"name": "org.example.notes", "installer": "com.android.vending"}, {"name": "org.example.watch", "installer": "com.sec.android.app.samsungapps"}},
		"system_packages": {{"name": "com.android.settings"}, {"name": "com.google.android.gms"}},
		"device_admins":   {{"package": "com.google.android.gms", "component": "com.google.android.gms/.Admin"}},
		"install_sources": {},
	}
	for k, v := range over {
		tables[k] = v
	}
	s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: "phone1", CollectedAt: Now.Add(-3600e9), Platform: "android", Tables: map[string]snapshot.Table{}}
	for k, v := range tables {
		s.Tables[k] = snapshot.Table{Source: "adb", Rows: v}
	}
	return s
}

func phoneRun(t *testing.T, s *snapshot.Snapshot) *Result {
	t.Helper()
	c, err := charter.Parse("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality | collector |\n|---|---|---|---|\n| phone1 | android | medium | adb |\n")
	if err != nil {
		t.Fatal(err)
	}
	return Run(Input{Charter: c, Snapshots: map[string]*snapshot.Snapshot{"phone1": s}, Now: Now})
}

func keys(r *Result) map[string]Finding {
	m := map[string]Finding{}
	for _, f := range r.Findings {
		m[f.Key] = f
	}
	return m
}

func TestAndroidClean(t *testing.T) {
	r := phoneRun(t, phoneSnap(nil))
	if len(r.Findings) != 0 {
		t.Fatalf("a healthy phone has findings: %+v", r.Findings)
	}
	status := map[string]string{}
	for _, c := range r.Checks {
		status[c.Name] = c.Status
	}
	for _, n := range []string{"inventory", "phone collection", "security patch level", "system integrity", "storage encryption", "screen lock", "debugging", "app sources", "apps with special rights", "apps that may install apps"} {
		if status[n] != "pass" {
			t.Errorf("check %q: %q", n, status[n])
		}
	}
	// None of the checks for a computer ran on it.
	for _, n := range []string{"collector hardening", "collector privileges", "secure boot"} {
		if _, ok := status[n]; ok {
			t.Errorf("check %q ran on a phone", n)
		}
	}
	if v := r.Hosts["phone1"]; v.OSName != "Android" || v.OSVersion != "16" || v.Product != "" || len(v.Notes) != 2 || v.Notes[0] != "Model: samsung SM-X000" {
		t.Errorf("host view: %+v", v)
	}
	if !strings.Contains(strings.Join(r.Coverage, "\n"), "single vulnerabilities are not") {
		t.Errorf("coverage does not say what is not checked: %v", r.Coverage)
	}
}

func TestAndroidFindings(t *testing.T) {
	s := phoneSnap(map[string]rowset{
		"props": kvRows("ro.build.version.release", "13", "ro.build.version.security_patch", "2026-03-01",
			"ro.boot.verifiedbootstate", "orange", "ro.boot.flash.locked", "0", "ro.build.type", "userdebug", "ro.debuggable", "1", "ro.crypto.state", "unencrypted"),
		"settings": kvRows("global/adb_wifi_enabled", "1", "global/package_verifier_user_consent", "-1",
			"secure/enabled_accessibility_services", "org.example.spy/.Svc:org.example.notes/.Fill:com.android.settings/.Talk:not a package/x",
			"secure/enabled_notification_listeners", "org.example.watch/.L:org.example.file/.L"),
		"device_state": kvRows("selinux", "Permissive", "lock_disabled", "true"),
		"packages": {{"name": "org.example.notes", "installer": "com.android.vending"}, {"name": "org.example.watch", "installer": "com.android.vending"},
			{"name": "org.example.spy"}, {"name": "org.example.file", "installer": "com.google.android.packageinstaller"}, {"name": "org.example.fdroid", "installer": "org.fdroid.fdroid"}},
		"device_admins":   {{"package": "org.example.spy"}, {"package": "com.google.android.gms"}},
		"install_sources": {{"package": "org.example.file"}, {"package": "com.android.settings"}, {"package": "com.android.vending"}},
	})
	f := keys(phoneRun(t, s))
	want := map[string]string{
		"android/phone1/patch-level": "high", "android/phone1/integrity": "high", "android/phone1/encryption": "high",
		"android/phone1/screen-lock": "high", "android/phone1/wireless-debugging": "medium", "android/phone1/play-protect": "medium",
		"android/phone1/sideloaded": "low", "android/phone1/special-access": "high", "android/phone1/install-sources": "low",
	}
	for k, sev := range want {
		if f[k].Severity != sev {
			t.Errorf("%s: severity %q, want %q", k, f[k].Severity, sev)
		}
	}
	if len(f) != len(want) {
		t.Errorf("findings: %d, want %d", len(f), len(want))
	}
	side := f["android/phone1/sideloaded"].Detail
	for _, w := range []string{"org.example.spy (no installer recorded", "org.example.file (installed from an app file", "org.example.fdroid (installed by org.fdroid.fdroid)"} {
		if !strings.Contains(side, w) {
			t.Errorf("sideloaded detail lacks %q:\n%s", w, side)
		}
	}
	if strings.Contains(side, "org.example.notes") {
		t.Error("a store app is listed as sideloaded")
	}
	sp := f["android/phone1/special-access"].Detail
	if !strings.Contains(sp, "org.example.spy") || !strings.Contains(sp, "org.example.notes (from Google Play)") || !strings.Contains(sp, "org.example.file") {
		t.Errorf("special access:\n%s", sp)
	}
	// A store app that only reads notifications, and apps built into the phone, are not listed.
	if strings.Contains(sp, "org.example.watch") || strings.Contains(sp, "com.android.settings") || strings.Contains(sp, "com.google.android.gms") || strings.Contains(sp, "not a package") {
		t.Errorf("special access lists too much:\n%s", sp)
	}
	if d := f["android/phone1/install-sources"].Detail; !strings.Contains(d, "org.example.file") || strings.Contains(d, "com.android.vending") || strings.Contains(d, "com.android.settings") {
		t.Errorf("install sources:\n%s", d)
	}
	if n := strings.Count(f["android/phone1/integrity"].Detail, "\n- "); n != 4 {
		t.Errorf("integrity lists %d signs, want 4:\n%s", n, f["android/phone1/integrity"].Detail)
	}
}

func TestAndroidPatchAge(t *testing.T) {
	for patch, want := range map[string]string{"2026-09-05": "", "2026-08-01": "medium", "2026-05-01": "high"} {
		p := phoneSnap(nil)
		rows := p.Tables["props"].Rows
		for _, r := range rows {
			if r["name"] == "ro.build.version.security_patch" {
				r["value"] = patch
			}
		}
		if got := keys(phoneRun(t, p))["android/phone1/patch-level"].Severity; got != want {
			t.Errorf("patch %s: %q, want %q", patch, got, want)
		}
	}
}

// What could not be read is said, and is not counted as fine.
func TestAndroidUnread(t *testing.T) {
	s := phoneSnap(nil)
	s.Tables["packages"] = snapshot.Table{Source: "adb", Error: "timed out"}
	s.Warnings = []string{"android-partial: device_state: locksettings get-disabled: Unknown command"}
	s.Tables["device_state"] = snapshot.Table{Source: "adb", Rows: kvRows("selinux", "Enforcing")}
	r := phoneRun(t, s)
	status := map[string]string{}
	for _, c := range r.Checks {
		status[c.Name] = c.Status + " " + c.Note
	}
	if !strings.HasPrefix(status["phone collection"], "fail") || !strings.Contains(status["phone collection"], "packages") || !strings.Contains(status["phone collection"], "part of device_state") {
		t.Errorf("phone collection: %s", status["phone collection"])
	}
	if !strings.HasPrefix(status["installed apps"], "skip") || !strings.HasPrefix(status["screen lock"], "skip") {
		t.Errorf("skips: %q %q", status["installed apps"], status["screen lock"])
	}
	if len(r.Findings) != 0 {
		t.Errorf("findings from data that was not read: %+v", r.Findings)
	}
}

// A snapshot of the wrong kind for its host is not assessed.
func TestAndroidMismatch(t *testing.T) {
	c, err := charter.Parse("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| phone1 | windows | medium |\n")
	if err != nil {
		t.Fatal(err)
	}
	s := phoneSnap(map[string]rowset{"device_state": kvRows("lock_disabled", "true")})
	r := Run(Input{Charter: c, Snapshots: map[string]*snapshot.Snapshot{"phone1": s}, Now: Now})
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Key, "android/") || strings.HasPrefix(f.Key, "collector/") {
			t.Errorf("assessed anyway: %s", f.Key)
		}
	}
	if !strings.Contains(strings.Join(r.Coverage, "\n"), "was not assessed") {
		t.Errorf("coverage: %v", r.Coverage)
	}
}

// A phone's newest snapshot is compared with the one before it: an app from
// outside the stores and a new special right are findings, a store app is not.
func TestAndroidChanges(t *testing.T) {
	c, err := charter.Parse("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality | collector |\n|---|---|---|---|\n| phone1 | android | medium | adb |\n")
	if err != nil {
		t.Fatal(err)
	}
	prev := phoneSnap(nil)
	prev.CollectedAt = Now.Add(-48 * 3600e9)
	cur := phoneSnap(map[string]rowset{
		"packages": {{"name": "org.example.notes", "installer": "com.android.vending", "version_code": "9"}, {"name": "org.example.watch", "installer": "com.sec.android.app.samsungapps"},
			{"name": "org.example.game", "installer": "com.android.vending"}, {"name": "org.example.tool"}},
		"settings": kvRows("global/adb_enabled", "1", "global/adb_wifi_enabled", "0", "global/package_verifier_user_consent", "1",
			"secure/enabled_accessibility_services", "com.android.settings/.Talk:org.example.notes/.Fill", "secure/enabled_notification_listeners", "org.example.watch/.L:org.example.game/.L"),
		"install_sources": {{"package": "org.example.tool"}},
	})
	run := func(p *snapshot.Snapshot) *Result {
		return Run(Input{Charter: c, Snapshots: map[string]*snapshot.Snapshot{"phone1": cur}, Previous: map[string]*snapshot.Snapshot{"phone1": p}, Now: Now})
	}
	r := run(prev)
	f := keys(r)
	apps, rights := f["change/phone1/apps"], f["change/phone1/app-rights"]
	if apps.Severity != "medium" || !strings.Contains(apps.Detail, "org.example.tool (no installer recorded") || strings.Contains(apps.Detail, "org.example.game") {
		t.Errorf("new apps: %+v", apps)
	}
	if rights.Severity != "high" || !strings.Contains(rights.Detail, "org.example.notes (from Google Play): can read the screen") ||
		!strings.Contains(rights.Detail, "org.example.tool (no installer recorded: put there over a cable or by a tool; new on the phone): may install other apps") ||
		strings.Contains(rights.Detail, "org.example.game") || strings.Contains(rights.Detail, "com.android.settings") {
		t.Errorf("new rights: %+v", rights)
	}
	if hc := r.Changes["phone1"]; hc == nil || len(hc.Review) != 2 {
		t.Errorf("changes: %+v", hc)
	}
	// The same snapshot twice: nothing changed, and an update is not a change.
	r = Run(Input{Charter: c, Snapshots: map[string]*snapshot.Snapshot{"phone1": cur}, Previous: map[string]*snapshot.Snapshot{"phone1": cur}, Now: Now})
	for k := range keys(r) {
		if strings.HasPrefix(k, "change/") {
			t.Errorf("a finding without a change: %s", k)
		}
	}
	// A list that could not be read last time makes nothing look new.
	blind := phoneSnap(nil)
	blind.Tables["device_admins"] = snapshot.Table{Source: "adb", Error: "timed out"}
	if _, ok := keys(run(blind))["change/phone1/app-rights"]; ok {
		t.Error("rights were compared with a list that was not read")
	}
	// No comparison without an earlier snapshot.
	r = Run(Input{Charter: c, Snapshots: map[string]*snapshot.Snapshot{"phone1": cur}, Previous: map[string]*snapshot.Snapshot{}, Now: Now})
	for _, ch := range r.Checks {
		if ch.Name == "changes" && ch.Status != "skip" {
			t.Errorf("changes without a previous snapshot: %+v", ch)
		}
	}
}
