package assess

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// Days after which an Android security patch level is a finding. Google
// publishes a bulletin every month; many phones get every third one.
const (
	androidPatchMedium = 90
	androidPatchHigh   = 180
)

// androidStores are the installers that count as a store: an app they
// installed went through that store's checks and gets its updates.
var androidStores = map[string]string{
	"com.android.vending":               "Google Play",
	"com.sec.android.app.samsungapps":   "Galaxy Store",
	"com.samsung.android.app.omcagent":  "the maker's setup",
	"com.sec.android.preloadinstaller":  "the maker's setup",
	"com.google.android.apps.restore":   "phone-to-phone copy",
	"com.sec.android.easyMover":         "phone-to-phone copy",
	"com.google.android.setupwizard":    "the maker's setup",
	"com.sec.android.app.setupwizard":   "the maker's setup",
	"com.android.managedprovisioning":   "work profile setup",
	"com.google.android.finsky.instant": "Google Play",
}

// androidFiles are the installers that mean "someone opened an app file".
var androidFiles = map[string]bool{
	"com.google.android.packageinstaller": true, "com.android.packageinstaller": true,
	"com.samsung.android.packageinstaller": true,
}

var androidPkgRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)

// android assesses a phone from the snapshot the adb collector wrote. It can
// say how the phone is set up and which apps hold which rights. It cannot say
// what an app does, and it does not match single vulnerabilities.
func (r *run) android(h charter.Host, s *snapshot.Snapshot, v *HostView) {
	name := h.Name
	kv := func(table string) map[string]string {
		m := map[string]string{}
		for _, row := range s.Rows(table) {
			m[row["name"]] = strings.TrimSpace(row["value"])
		}
		return m
	}
	props, settings, state := kv("props"), kv("settings"), kv("device_state")
	info := s.First("adb_info")

	v.OSName, v.OSVersion = "Android", props["ro.build.version.release"]
	if m := strings.TrimSpace(props["ro.product.manufacturer"] + " " + props["ro.product.model"]); m != "" {
		v.Notes = append(v.Notes, "Model: "+m)
	}
	v.Packages = len(s.Rows("packages")) + len(s.Rows("system_packages"))
	if p := props["ro.build.version.security_patch"]; p != "" {
		v.Notes = append(v.Notes, "Android security patch level "+p)
	}

	r.cover(name + " is a phone read over a USB cable: its patch level, how the system is set up, and which apps hold special rights are checked. What its apps do, its messages and links, and single vulnerabilities are not.")
	r.cover("whitehat cannot tell whether USB debugging on " + name + " was switched off again after the collection; it has to be on while the phone is read.")

	// What could not be read.
	var unread []string
	for _, t := range []string{"props", "settings", "device_state", "packages", "system_packages", "device_admins", "install_sources"} {
		if !s.Has(t) {
			unread = append(unread, t)
		}
	}
	for _, w := range s.Warnings {
		if strings.HasPrefix(w, "android-partial: ") {
			unread = append(unread, "part of "+strings.SplitN(strings.TrimPrefix(w, "android-partial: "), ":", 2)[0])
		}
	}
	note := "adb " + info["version"]
	if info["server"] == "reused" {
		note += "; an adb server that was already running was used"
	}
	if len(unread) > 0 {
		r.check(name, "phone collection", "fail", "could not read: "+strings.Join(unread, ", "))
		r.cover("On " + name + " these parts could not be read, so the checks that need them were skipped: " + strings.Join(unread, ", ") + ".")
	} else {
		r.check(name, "phone collection", "pass", note)
	}
	if !s.Has("props") {
		return // not even the basics: nothing below can be trusted to mean anything
	}
	evProps := r.snapEv(s, "props")

	// Security patch level.
	patch := props["ro.build.version.security_patch"]
	if when, err := time.Parse("2006-01-02", patch); err != nil {
		r.check(name, "security patch level", "skip", "the phone did not report one")
	} else if age := int(r.in.Now.Sub(when).Hours() / 24); age > androidPatchMedium {
		sev := "medium"
		if age > androidPatchHigh {
			sev = "high"
		}
		r.check(name, "security patch level", "fail", fmt.Sprintf("%s, %d days old", patch, age))
		r.add(Finding{
			Key: "android/" + name + "/patch-level", Host: name, Category: "updates", Severity: bump(sev, h.Criticality, "critical"),
			Title:          fmt.Sprintf("%s has not had a security update for %d days", name, age),
			Detail:         fmt.Sprintf("The Android security patch level of %s is %s. Google publishes fixes every month, and some of the holes they close are already being used in attacks when the fix comes out. Everything fixed since %s is still open on this phone. whitehat does not list the single vulnerabilities.", name, patch, patch),
			Recommendation: "On the phone: Settings > Software update > Download and install. If none is offered, the maker has not released one for this model; check the maker's update schedule to see whether the phone is still supported.",
			Evidence: []string{evProps, r.ruleEv("android-patch-age",
				fmt.Sprintf("Android security bulletins come out monthly; whitehat reports a patch level older than %d days as medium and older than %d days as high", androidPatchMedium, androidPatchHigh),
				"https://source.android.com/docs/security/bulletin")},
			Facts: map[string]string{"patch_level": patch, "android": props["ro.build.version.release"]},
		})
	} else {
		r.check(name, "security patch level", "pass", fmt.Sprintf("%s, %d days old", patch, age))
	}

	// Is this still the system the maker shipped?
	var broken []string
	if b := props["ro.boot.verifiedbootstate"]; b != "" && b != "green" {
		broken = append(broken, "verified boot reports \""+b+"\" instead of \"green\": the system that starts is not the maker's signed one, or the lock that guarantees it is open")
	}
	if props["ro.boot.flash.locked"] == "0" || props["ro.boot.vbmeta.device_state"] == "unlocked" {
		broken = append(broken, "the bootloader is unlocked, so anyone holding the phone can replace its system")
	}
	if props["ro.debuggable"] == "1" || (props["ro.build.type"] != "" && props["ro.build.type"] != "user") {
		broken = append(broken, "it runs a development build (type \""+props["ro.build.type"]+"\"), which gives full control over a cable")
	}
	if strings.Contains(props["ro.build.tags"], "test-keys") {
		broken = append(broken, "the system is signed with test keys, not the maker's")
	}
	if props["ro.boot.warranty_bit"] == "1" {
		broken = append(broken, "Samsung's Knox bit is set: unofficial software was started on this phone at some point")
	}
	evIntegrity := []string{evProps}
	if se, ok := state["selinux"]; ok && se != "" && !strings.EqualFold(se, "Enforcing") {
		broken = append(broken, "Android's access control (SELinux) is \""+se+"\" instead of enforcing")
		evIntegrity = append(evIntegrity, r.snapEv(s, "device_state"))
	}
	if len(broken) > 0 {
		r.check(name, "system integrity", "fail", plural(len(broken), "sign", "signs")+" of a modified system")
		r.add(Finding{
			Key: "android/" + name + "/integrity", Host: name, Category: "integrity", Severity: "high",
			Title:          "The system on " + name + " is not the locked one its maker shipped",
			Detail:         "A phone's protections rest on a locked, verified system. On " + name + ":\n- " + strings.Join(broken, "\n- "),
			Recommendation: "If you unlocked or rooted this phone on purpose, record that as your decision. If you did not, stop using it for accounts and payments, and restore the maker's system with the maker's own tool (a factory reset alone does not undo this).",
			Evidence:       evIntegrity,
		})
	} else {
		r.check(name, "system integrity", "pass", "verified boot "+orUnknown(props["ro.boot.verifiedbootstate"])+", release build")
	}

	// Storage encryption.
	switch c := props["ro.crypto.state"]; {
	case c == "":
		r.check(name, "storage encryption", "skip", "the phone did not report it")
	case c != "encrypted":
		r.check(name, "storage encryption", "fail", c)
		r.add(Finding{
			Key: "android/" + name + "/encryption", Host: name, Category: "encryption", Severity: "high",
			Title:          "The storage of " + name + " is not encrypted",
			Detail:         "The phone reports its storage as \"" + c + "\". Whoever takes the phone can read what is on it without knowing the screen lock.",
			Recommendation: "Switch on encryption in Settings > Security. On a phone this old that has no such switch, treat everything on it as readable by whoever holds it.",
			Evidence:       []string{evProps},
		})
	default:
		r.check(name, "storage encryption", "pass", strings.TrimSpace("encrypted "+props["ro.crypto.type"]))
	}

	// Screen lock.
	switch l, ok := state["lock_disabled"]; {
	case !ok || (l != "true" && l != "false"):
		r.check(name, "screen lock", "skip", "the phone did not say whether a lock is set")
	case l == "true":
		r.check(name, "screen lock", "fail", "switched off")
		r.add(Finding{
			Key: "android/" + name + "/screen-lock", Host: name, Category: "access", Severity: "high",
			Title:          name + " has no screen lock",
			Detail:         "The screen lock is switched off. Anyone who picks the phone up has your mail, messages, saved passwords and sign-in codes, and the storage encryption protects nothing without a lock.",
			Recommendation: "Set a PIN of six digits or more, or a password: Settings > Lock screen > Screen lock type.",
			Evidence:       []string{r.snapEv(s, "device_state")},
		})
	default:
		r.check(name, "screen lock", "pass", "a lock is set (its kind and strength are not readable)")
	}

	// Debugging and app scanning.
	if s.Has("settings") {
		evSet := r.snapEv(s, "settings")
		usb := "USB debugging was on for this collection, as it has to be. Switch it off on the phone now: Settings > Developer options > USB debugging"
		switch {
		case settings["global/adb_wifi_enabled"] == "1" && info["transport"] == "usb":
			r.check(name, "debugging", "fail", "wireless debugging is on")
			r.add(Finding{
				Key: "android/" + name + "/wireless-debugging", Host: name, Category: "exposure", Severity: "medium",
				Title:          "Wireless debugging is switched on on " + name,
				Detail:         "The phone accepts debugging connections over Wi-Fi. A computer paired with it has the same reach as one on the cable (install apps, read app data that allows backup, press buttons), from anywhere on the same network. This collection came over the cable and did not need it.",
				Recommendation: "On the phone: Settings > Developer options > Wireless debugging: off. Under the same entry, remove paired devices you do not use.",
				Evidence:       []string{evSet},
			})
		case settings["global/adb_wifi_enabled"] == "1":
			r.check(name, "debugging", "pass", "this collection came over wireless debugging, which is therefore on. Switch it off on the phone now: Settings > Developer options > Wireless debugging")
		default:
			r.check(name, "debugging", "pass", usb)
		}
		if settings["global/package_verifier_user_consent"] == "-1" {
			r.check(name, "app scanning", "fail", "Play Protect scanning is switched off")
			r.add(Finding{
				Key: "android/" + name + "/play-protect", Host: name, Category: "protection", Severity: "medium",
				Title:          "Play Protect app scanning is switched off on " + name,
				Detail:         "The setting that lets Google Play Protect check apps for harmful behaviour is declined on this phone. Play Protect is the phone's own malware check; whitehat does not replace it.",
				Recommendation: "On the phone: Play Store > your picture > Play Protect > settings (gear) > Scan apps with Play Protect: on.",
				Evidence:       []string{evSet},
			})
		} else if c, ok := settings["global/package_verifier_user_consent"]; ok && c != "" && c != "null" {
			r.check(name, "app scanning", "pass", "Play Protect scanning is not switched off")
		}
	}

	r.androidApps(h, s)
	r.androidChanges(h, s)
}

// androidApps reports apps that did not come from a store, and apps that hold
// the rights an attacker wants most.
func (r *run) androidApps(h charter.Host, s *snapshot.Snapshot) {
	name := h.Name
	if !s.Has("packages") || !s.Has("system_packages") {
		r.check(name, "installed apps", "skip", "the list of apps could not be read")
		return
	}
	evPk := r.snapEv(s, "packages")
	installed := androidInstalled(s)
	fromStore := func(pkg string) bool { return androidFromStore(installed, pkg) }
	origin := func(pkg string) string { return androidOrigin(installed, pkg) }

	var outside []string
	for pkg := range installed {
		if !fromStore(pkg) {
			outside = append(outside, pkg)
		}
	}
	sort.Strings(outside)
	if len(outside) == 0 {
		r.check(name, "app sources", "pass", plural(len(installed), "installed app", "installed apps")+", all from a store")
	} else {
		lines := make([]string, len(outside))
		for i, pkg := range outside {
			lines[i] = pkg + " (" + origin(pkg) + ")"
		}
		r.check(name, "app sources", "fail", plural(len(outside), "app", "apps")+" not from a store")
		r.add(Finding{
			Key: "android/" + name + "/sideloaded", Host: name, Category: "apps", Severity: "low",
			Title: fmt.Sprintf("%s on %s did not come from an app store", plural(len(outside), "app", "apps"), name),
			Detail: "Apps from Google Play or the Galaxy Store are checked by the store and updated by it. These were installed another way, so nobody checked them and nothing updates them:\n- " + strings.Join(lines, "\n- ") +
				"\nThe names are the apps' internal names. whitehat does not know what each app does.",
			Recommendation: "For each one: if you installed it on purpose and still use it, record that as your decision. Remove the ones you do not recognise or no longer use (Settings > Apps).",
			Evidence:       []string{evPk},
			Facts:          map[string]string{"count": fmt.Sprint(len(outside)), "apps": listLimit(outside, 20)},
		})
	}

	// Special rights, per installed app.
	rights := androidRights(s, installed, false)
	evidence := []string{evPk}
	if s.Has("settings") {
		evidence = append(evidence, r.snapEv(s, "settings"))
	}
	if s.Has("device_admins") {
		evidence = append(evidence, r.snapEv(s, "device_admins"))
	}
	sev := ""
	var lines []string
	quiet := 0 // store apps that only read notifications: common, not listed
	var pkgs []string
	for pkg := range rights {
		pkgs = append(pkgs, pkg)
	}
	sort.Strings(pkgs)
	for _, pkg := range pkgs {
		strong := false
		for _, x := range rights[pkg] {
			strong = strong || x != rNotify
		}
		var s2 string
		switch store := fromStore(pkg); {
		case !store && strong:
			s2 = "high"
		case !store:
			s2 = "medium"
		case strong:
			s2 = "low"
		default:
			quiet++
			continue
		}
		sev = maxSev(sev, s2)
		lines = append(lines, pkg+" ("+origin(pkg)+"): "+strings.Join(rights[pkg], "; "))
	}
	switch {
	case !s.Has("settings") && !s.Has("device_admins"):
		r.check(name, "apps with special rights", "skip", "the settings that list them could not be read")
	case len(lines) == 0:
		r.check(name, "apps with special rights", "pass", fmt.Sprintf("no installed app is an accessibility service or device administrator; %s read notifications", plural(quiet, "store app", "store apps")))
	default:
		r.check(name, "apps with special rights", "fail", plural(len(lines), "installed app", "installed apps")+" with rights worth a look")
		r.add(Finding{
			Key: "android/" + name + "/special-access", Host: name, Category: "apps", Severity: bump(sev, h.Criticality, "critical"),
			Title: fmt.Sprintf("%s on %s %s the rights that spying apps ask for", plural(len(lines), "app", "apps"), name, map[bool]string{true: "holds", false: "hold"}[len(lines) == 1]),
			Detail: "An accessibility service sees everything on the screen and can tap for you; a device administrator can lock or erase the phone; a notification reader sees every message and sign-in code. Password managers and screen readers need such rights, and so does stalkerware. An app that holds them and did not come from a store deserves the closest look.\n- " +
				strings.Join(lines, "\n- "),
			Recommendation: "For each app, decide whether it should have that right. Take it away in Settings > Accessibility > Installed apps, Settings > Security > Device admin apps, or Settings > Notifications > Notification access. Remove any app you do not recognise.",
			Evidence:       evidence,
			Facts:          map[string]string{"apps": listLimit(pkgs, 20)},
		})
	}

	// Apps that may install other apps.
	if !s.Has("install_sources") {
		r.check(name, "apps that may install apps", "skip", "the phone did not answer")
		return
	}
	var may []string
	for _, row := range s.Rows("install_sources") {
		pkg := row["package"]
		if _, ok := installed[pkg]; ok && androidStores[pkg] == "" {
			may = append(may, pkg+" ("+origin(pkg)+")")
		}
	}
	sort.Strings(may)
	if len(may) == 0 {
		r.check(name, "apps that may install apps", "pass", "no installed app outside the stores has that right")
		return
	}
	r.check(name, "apps that may install apps", "fail", plural(len(may), "installed app", "installed apps")+" may install others")
	r.add(Finding{
		Key: "android/" + name + "/install-sources", Host: name, Category: "apps", Severity: "low",
		Title:          fmt.Sprintf("%s on %s may install other apps", plural(len(may), "app", "apps"), name),
		Detail:         "You once allowed these apps to install app files (\"Install unknown apps\"). A browser or chat app with that right is the usual way a harmful app gets onto a phone: one tap on a download installs it.\n- " + strings.Join(may, "\n- "),
		Recommendation: "Take the right away from each app that does not need it today: Settings > Apps > Special access > Install unknown apps. You can allow it again for the minute you need it.",
		Evidence:       []string{evPk, r.snapEv(s, "install_sources")},
	})
}

// The rights whitehat reads for an installed app, in words.
const (
	rAccess  = "can read the screen and act for you (accessibility)"
	rAdmin   = "is a device administrator (can lock or erase the phone)"
	rNotify  = "can read your notifications, sign-in codes included"
	rInstall = "may install other apps"
)

// androidInstalled returns the installer of every app that was installed on
// the phone and is not built into it; "" means none was recorded.
func androidInstalled(s *snapshot.Snapshot) map[string]string {
	system := map[string]bool{}
	for _, row := range s.Rows("system_packages") {
		system[row["name"]] = true
	}
	installed := map[string]string{}
	for _, row := range s.Rows("packages") {
		if androidPkgRe.MatchString(row["name"]) && !system[row["name"]] {
			installed[row["name"]] = row["installer"]
		}
	}
	return installed
}

func androidFromStore(installed map[string]string, pkg string) bool {
	_, ok := androidStores[installed[pkg]]
	return ok
}

// androidOrigin says in words how an installed app got onto the phone.
func androidOrigin(installed map[string]string, pkg string) string {
	i := installed[pkg]
	switch {
	case i == "":
		return "no installer recorded: put there over a cable or by a tool"
	case androidFiles[i]:
		return "installed from an app file someone opened"
	case androidStores[i] != "":
		return "from " + androidStores[i]
	}
	return "installed by " + i
}

// androidRights lists, for each installed app, the special rights the
// snapshot shows it holds. withInstall adds the right to install other apps,
// which has a finding of its own.
func androidRights(s *snapshot.Snapshot, installed map[string]string, withInstall bool) map[string][]string {
	rights := map[string][]string{}
	grant := func(pkg, right string) {
		if _, ok := installed[pkg]; !ok {
			return // built into the phone
		}
		for _, x := range rights[pkg] {
			if x == right {
				return
			}
		}
		rights[pkg] = append(rights[pkg], right)
	}
	components := func(v string) (pkgs []string) {
		if v == "null" {
			return nil
		}
		for _, c := range strings.Split(v, ":") {
			if pkg := strings.SplitN(strings.TrimSpace(c), "/", 2)[0]; androidPkgRe.MatchString(pkg) {
				pkgs = append(pkgs, pkg)
			}
		}
		return pkgs
	}
	settings := map[string]string{}
	for _, row := range s.Rows("settings") {
		settings[row["name"]] = strings.TrimSpace(row["value"])
	}
	for _, pkg := range components(settings["secure/enabled_accessibility_services"]) {
		grant(pkg, rAccess)
	}
	for _, pkg := range components(settings["secure/enabled_notification_listeners"]) {
		grant(pkg, rNotify)
	}
	for _, row := range s.Rows("device_admins") {
		grant(row["package"], rAdmin)
	}
	if withInstall {
		for _, row := range s.Rows("install_sources") {
			if androidStores[row["package"]] == "" {
				grant(row["package"], rInstall)
			}
		}
	}
	return rights
}
