package collect

// The Android collector. A phone cannot run osquery, and an app on it cannot
// look at other apps. What a person can do is connect the phone by cable,
// switch USB debugging on and approve this computer on the phone's screen;
// adb then answers a few questions about the phone.
//
// The rules are the ones the osquery collector follows:
//   - the only commands that can run are the ones compiled in below, and all of
//     them read; none takes a value from the phone, a file or the network;
//   - a person starts each collection and approves it on the phone;
//   - nothing stays running: an adb server this program started is stopped
//     again, and the key it showed the phone is deleted with its folder.
//
// What comes back from the phone is untrusted, like every snapshot.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"whitehat/internal/snapshot"
)

// Android is the platform name in a phone's snapshot.
const Android = "android"

// AndroidCommand is one fixed, read-only command run as "adb shell <Shell>".
type AndroidCommand struct {
	Table string `json:"table"`
	Why   string `json:"why"`
	Shell string `json:"shell"`
	// Name is set for a command whose whole answer is one value: the row is
	// {name, value}. Otherwise parse turns the output into rows.
	Name  string `json:"name,omitempty"`
	parse func(out string) []map[string]string
}

func setting(ns, key, why string) AndroidCommand {
	return AndroidCommand{Table: "settings", Name: ns + "/" + key, Shell: "settings get " + ns + " " + key, Why: why}
}

// AndroidPack is everything the Android collector can ask a phone.
var AndroidPack = []AndroidCommand{
	{Table: "props", Shell: "getprop", parse: parseProps,
		Why: "Android version, security patch level, model, and whether the system is locked, verified and encrypted. Only the properties listed at the end are kept; serial numbers and network details are not."},
	setting("global", "adb_enabled", "whether USB debugging is on (it has to be, for this collection)"),
	setting("global", "adb_wifi_enabled", "whether wireless debugging is on"),
	setting("global", "development_settings_enabled", "whether developer options are on"),
	setting("global", "package_verifier_user_consent", "whether Play Protect may scan apps"),
	setting("secure", "enabled_accessibility_services", "which apps may read the screen and act for you"),
	setting("secure", "enabled_notification_listeners", "which apps may read your notifications"),
	{Table: "device_state", Name: "selinux", Shell: "getenforce", Why: "whether Android's access control is enforcing"},
	{Table: "device_state", Name: "lock_disabled", Shell: "locksettings get-disabled", Why: "whether the screen lock is switched off"},
	{Table: "packages", Shell: "pm list packages -3 -i --show-versioncode", parse: parsePackages,
		Why: "apps you or someone else installed, and which store or program installed each. Names and version numbers only."},
	{Table: "system_packages", Shell: "pm list packages -s", parse: parsePackages,
		Why: "names of the apps that came with the phone, to tell them from installed ones"},
	{Table: "device_admins", Shell: "dumpsys device_policy", parse: parseDeviceAdmins,
		Why: "which apps are device administrators. Only the app names are kept from this output."},
	{Table: "install_sources", Shell: "appops query-op REQUEST_INSTALL_PACKAGES allow", parse: parseAppOps,
		Why: "which apps are allowed to install other apps"},
}

// AndroidProps are the system properties kept from getprop.
var AndroidProps = []string{
	"ro.build.version.release", "ro.build.version.sdk", "ro.build.version.security_patch",
	"ro.vendor.build.security_patch", "ro.build.version.incremental",
	"ro.build.type", "ro.build.tags", "ro.debuggable", "ro.secure",
	"ro.product.manufacturer", "ro.product.brand", "ro.product.model",
	"ro.boot.verifiedbootstate", "ro.boot.flash.locked", "ro.boot.vbmeta.device_state",
	"ro.boot.warranty_bit", "ro.crypto.state", "ro.crypto.type",
}

// AndroidOptions control one collection from a phone.
type AndroidOptions struct {
	AdbPath     string        // adb; default: next to this program, then PATH
	Serial      string        // which device, when more than one is attached
	Host        string        // name used in the charter
	Timeout     time.Duration // per command
	Wait        time.Duration // how long to wait for the phone and its approval
	AllowUnsafe bool          // run elevated even if a non-administrator could replace adb
	Version     string        // collector version
	Stderr      io.Writer
}

// adbRun runs adb with the given arguments and returns what it printed.
type adbRun func(ctx context.Context, timeout time.Duration, args ...string) (string, error)

var (
	serialRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}$`)
	packageRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)
	adbVerRe  = regexp.MustCompile(`(?m)^Version\s+(\S+)`)
)

// adbPoll is how often the collector looks for the phone while it waits.
var adbPoll = 2 * time.Second

const (
	adbServer  = "127.0.0.1:5037"
	maxAdbOut  = 16 << 20
	maxAppRows = 5000
)

// RunAndroid collects a snapshot from the one phone attached to this computer.
func RunAndroid(ctx context.Context, opt AndroidOptions) (*snapshot.Snapshot, error) {
	if opt.Host == "" {
		return nil, errors.New("a phone does not know its name in the charter; pass -host")
	}
	if opt.Serial != "" && !serialRe.MatchString(opt.Serial) {
		return nil, fmt.Errorf("-serial %q is not a device name adb prints", opt.Serial)
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 60 * time.Second
	}
	if opt.Wait <= 0 {
		opt.Wait = 2 * time.Minute
	}
	if opt.Stderr == nil {
		opt.Stderr = io.Discard
	}
	bin, err := resolveAdb(opt.AdbPath)
	if err != nil {
		return nil, err
	}
	var warnings []string
	// adb needs no administrator rights. Started from a window opened as administrator, a
	// copy an ordinary user can replace would run with those rights.
	if isElevated() {
		if problem := unsafeBinary(bin, runtime.GOOS); problem != "" {
			if !opt.AllowUnsafe {
				return nil, fmt.Errorf("refusing to run %s as administrator: %s. Run this from an ordinary (not elevated) window instead", bin, problem)
			}
			warnings = append(warnings, "unsafe-adb-location: "+problem)
		}
	}
	sum, err := fileSHA256(bin)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "whitehat-adb-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	env := append(cleanEnv(runtime.GOOS, tmp), "ANDROID_USER_HOME="+filepath.Join(tmp, ".android"))
	run := func(ctx context.Context, timeout time.Duration, args ...string) (string, error) {
		return execAdb(ctx, bin, env, timeout, args...)
	}

	// An adb server that is already running holds the cable; a second one
	// cannot. Use it, and say so. Otherwise the server started here has its own
	// key in a folder that is deleted afterwards, so the approval given on the
	// phone is good for this collection only.
	server := "own"
	if c, err := net.DialTimeout("tcp", adbServer, time.Second); err == nil {
		c.Close()
		server = "reused"
		warnings = append(warnings, "adb-server-reused: an adb server was already running on this computer; it was used and left running")
		fmt.Fprintln(opt.Stderr, "note: an adb server was already running; using it and leaving it running")
	} else {
		defer func() {
			kctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			run(kctx, 10*time.Second, "kill-server")
			time.Sleep(300 * time.Millisecond) // let it release its log file before the folder goes
		}()
	}

	verOut, err := run(ctx, 30*time.Second, "version")
	if err != nil {
		return nil, fmt.Errorf("%s version failed: %v", bin, err)
	}
	ver := ""
	if m := adbVerRe.FindStringSubmatch(verOut); m != nil {
		ver = m[1]
	}
	meta := map[string]string{"path": bin, "version": ver, "sha256": sum, "server": server}
	s, err := collectAndroid(ctx, opt, run, meta)
	if err != nil {
		return nil, err
	}
	s.Warnings = append(warnings, s.Warnings...)
	return s, nil
}

// collectAndroid waits for the phone, then runs the pack.
func collectAndroid(ctx context.Context, opt AndroidOptions, run adbRun, meta map[string]string) (*snapshot.Snapshot, error) {
	dev, err := waitDevice(ctx, opt, run)
	if err != nil {
		return nil, err
	}
	id := sha256.Sum256([]byte(dev.serial))
	meta["transport"], meta["device_id"] = dev.transport, hex.EncodeToString(id[:8])
	who := ""
	if u, err := user.Current(); err == nil {
		who = u.Username
	}
	s := &snapshot.Snapshot{
		Schema:      snapshot.Schema,
		Host:        strings.ToLower(opt.Host),
		CollectedAt: time.Now().UTC().Truncate(time.Second),
		Platform:    Android,
		Collector:   snapshot.Collector{Version: opt.Version, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, User: who},
		Osquery:     snapshot.Osquery{Flags: []string{}},
		Tables: map[string]snapshot.Table{
			"adb_info": {Source: "adb", Query: "adb version; adb devices -l", Rows: []map[string]string{meta}},
		},
	}
	var order []string
	failed := map[string]int{}
	asked := map[string]int{}
	for _, c := range AndroidPack {
		t, ok := s.Tables[c.Table]
		if !ok {
			order = append(order, c.Table)
			t = snapshot.Table{Source: "adb", Rows: []map[string]string{}}
		}
		if t.Query != "" {
			t.Query += "; "
		}
		t.Query += "adb shell " + c.Shell
		asked[c.Table]++
		start := time.Now()
		out, err := run(ctx, opt.Timeout, append([]string{"-s", dev.serial, "shell"}, strings.Fields(c.Shell)...)...)
		t.Millis += time.Since(start).Milliseconds()
		switch {
		case err != nil:
			failed[c.Table]++
			if t.Error != "" {
				t.Error += "; "
			}
			t.Error += c.Shell + ": " + firstLine(err.Error())
		case c.Name != "":
			t.Rows = append(t.Rows, map[string]string{"name": c.Name, "value": firstLine(out)})
		default:
			t.Rows = append(t.Rows, c.parse(out)...)
		}
		s.Tables[c.Table] = t
	}
	for _, name := range order {
		t := s.Tables[name]
		sum := sha256.Sum256([]byte(t.Query))
		t.QuerySHA = hex.EncodeToString(sum[:])
		// A table made of several questions counts as read when any of them was
		// answered; the ones that failed are named in a warning instead.
		if t.Error != "" && failed[name] < asked[name] {
			s.Warnings = append(s.Warnings, "android-partial: "+name+": "+t.Error)
			t.Error = ""
		}
		s.Tables[name] = t
		if t.Error != "" {
			fmt.Fprintf(opt.Stderr, "  %-20s error: %s\n", name, firstLine(t.Error))
		} else {
			fmt.Fprintf(opt.Stderr, "  %-20s %d rows\n", name, len(t.Rows))
		}
	}
	return s, nil
}

type adbDevice struct{ serial, state, transport string }

// parseDevices reads "adb devices -l".
func parseDevices(out string) []adbDevice {
	var list []adbDevice
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || strings.HasPrefix(l, "List of") || strings.HasPrefix(l, "*") || !serialRe.MatchString(f[0]) {
			continue
		}
		d := adbDevice{serial: f[0], state: f[1], transport: "wifi"}
		if d.state == "no" && len(f) > 2 { // "no permissions"
			d.state = "no permissions"
		}
		for _, x := range f[2:] {
			if strings.HasPrefix(x, "usb:") {
				d.transport = "usb"
			}
		}
		if d.transport == "wifi" && !strings.ContainsAny(d.serial, ":") && !strings.Contains(d.serial, "_tcp") {
			d.transport = "usb" // an older adb prints no usb: field
		}
		list = append(list, d)
	}
	return list
}

func waitDevice(ctx context.Context, opt AndroidOptions, run adbRun) (adbDevice, error) {
	deadline := time.Now().Add(opt.Wait)
	said := ""
	say := func(msg string) {
		if msg != said {
			fmt.Fprintln(opt.Stderr, msg)
			said = msg
		}
	}
	for {
		out, err := run(ctx, 30*time.Second, "devices", "-l")
		if err != nil {
			return adbDevice{}, fmt.Errorf("adb devices failed: %v", err)
		}
		var mine []adbDevice
		for _, d := range parseDevices(out) {
			if opt.Serial == "" || d.serial == opt.Serial {
				mine = append(mine, d)
			}
		}
		switch {
		case len(mine) > 1:
			var names []string
			for _, d := range mine {
				names = append(names, d.serial)
			}
			return adbDevice{}, fmt.Errorf("more than one device is attached (%s); unplug the others or pass -serial", strings.Join(names, ", "))
		case len(mine) == 0:
			say("Waiting for the phone: connect it by USB cable, with USB debugging on (Settings > Developer options).")
		case mine[0].state == "device":
			return mine[0], nil
		case mine[0].state == "unauthorized":
			say("Waiting for your approval: unlock the phone and tap Allow on \"Allow USB debugging?\". Leave \"Always allow\" unticked.")
		default:
			say("The phone is attached but reports \"" + mine[0].state + "\"; waiting. Unplugging and plugging it in again can help.")
		}
		if time.Now().After(deadline) {
			return adbDevice{}, fmt.Errorf("no approved phone after %s", opt.Wait)
		}
		select {
		case <-ctx.Done():
			return adbDevice{}, ctx.Err()
		case <-time.After(adbPoll):
		}
	}
}

func resolveAdb(path string) (string, error) {
	name := "adb"
	if runtime.GOOS == windows {
		name = "adb.exe"
	}
	var candidates []string
	if path != "" {
		candidates = []string{path}
	} else {
		if exe, err := os.Executable(); err == nil {
			dir := filepath.Dir(exe)
			candidates = append(candidates, filepath.Join(dir, name), filepath.Join(dir, "platform-tools", name))
		}
		if p, err := exec.LookPath("adb"); err == nil {
			candidates = append(candidates, p)
		}
	}
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			continue
		}
		if st, err := os.Stat(real); err == nil && st.Mode().IsRegular() {
			return real, nil
		}
	}
	if path != "" {
		return "", fmt.Errorf("adb not found at %s", path)
	}
	return "", errors.New("adb not found. Install Google's Android SDK Platform-Tools (https://developer.android.com/tools/releases/platform-tools) and pass -adb <path to adb>")
}

type capBuffer struct {
	bytes.Buffer
	over bool
}

func (b *capBuffer) Write(p []byte) (int, error) {
	if room := maxAdbOut - b.Len(); len(p) > room {
		b.over = true
		if room > 0 {
			b.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

func execAdb(ctx context.Context, bin string, env []string, timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	cmd.WaitDelay = 5 * time.Second
	var out, errb capBuffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return "", fmt.Errorf("timed out after %s", timeout)
	}
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New(firstLine(msg))
	}
	if out.over {
		return "", errors.New("the answer was larger than 16 MB")
	}
	return out.String(), nil
}

var propRe = regexp.MustCompile(`^\[([^\]]+)\]: \[(.*)\]\s*$`)

// parseProps keeps the allowlisted properties from getprop's "[name]: [value]" lines.
func parseProps(out string) []map[string]string {
	keep := map[string]bool{}
	for _, p := range AndroidProps {
		keep[p] = true
	}
	rows := []map[string]string{}
	for _, l := range lines(out) {
		if m := propRe.FindStringSubmatch(l); m != nil && keep[m[1]] {
			rows = append(rows, map[string]string{"name": m[1], "value": m[2]})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i]["name"] < rows[j]["name"] })
	return rows
}

// parsePackages reads "pm list packages" lines such as
// "package:org.example.app versionCode:42 installer=com.android.vending".
func parsePackages(out string) []map[string]string {
	rows := []map[string]string{}
	seen := map[string]bool{}
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) == 0 || !strings.HasPrefix(f[0], "package:") {
			continue
		}
		name := strings.TrimPrefix(f[0], "package:")
		if !packageRe.MatchString(name) || seen[name] || len(rows) >= maxAppRows {
			continue
		}
		seen[name] = true
		row := map[string]string{"name": name}
		for _, x := range f[1:] {
			switch {
			case strings.HasPrefix(x, "versionCode:"):
				row["version_code"] = strings.TrimPrefix(x, "versionCode:")
			case strings.HasPrefix(x, "installer="):
				if i := strings.TrimPrefix(x, "installer="); packageRe.MatchString(i) {
					row["installer"] = i
				}
			}
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i]["name"] < rows[j]["name"] })
	return rows
}

var adminRe = regexp.MustCompile(`^\s+([A-Za-z][A-Za-z0-9_.]*)/([A-Za-z0-9_.$]+):\s*$`)

// parseDeviceAdmins keeps the component names listed under "Enabled Device
// Admins" in "dumpsys device_policy" and nothing else of that output.
func parseDeviceAdmins(out string) []map[string]string {
	rows := []map[string]string{}
	seen := map[string]bool{}
	in := false
	for _, l := range lines(out) {
		switch {
		case strings.Contains(l, "Enabled Device Admins"):
			in = true
		case in && strings.TrimSpace(l) != "" && !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t"):
			in = false
		case in:
			if m := adminRe.FindStringSubmatch(l); m != nil && packageRe.MatchString(m[1]) && !seen[m[1]+"/"+m[2]] {
				seen[m[1]+"/"+m[2]] = true
				rows = append(rows, map[string]string{"package": m[1], "component": m[1] + "/" + m[2]})
			}
		}
	}
	return rows
}

// parseAppOps reads one package name per line.
func parseAppOps(out string) []map[string]string {
	rows := []map[string]string{}
	for _, l := range lines(out) {
		if p := strings.TrimSpace(l); packageRe.MatchString(p) && len(rows) < maxAppRows {
			rows = append(rows, map[string]string{"package": p})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i]["package"] < rows[j]["package"] })
	return rows
}

func lines(s string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		out = append(out, strings.TrimRight(sc.Text(), "\r"))
	}
	return out
}
