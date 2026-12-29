package hunt

import (
	"strings"
	"testing"
	"time"
)

// kindsOf lists each signal as "kind: detail".
func kindsOf(rep *HostReport) string {
	var out []string
	for _, s := range rep.Signals {
		out = append(out, s.Kind+": "+s.Detail)
	}
	return strings.Join(out, "\n")
}

const svchost = `C:\Windows\System32\svchost.exe`

func port7680(path string) map[string]string {
	return map[string]string{"port": "7680", "protocol": "6", "address": "0.0.0.0", "process": "svchost.exe", "process_path": path}
}

// A port that was established before and comes back is not new; one first
// seen in the last week, or held by another program, still is.
func TestSeenBeforeIsNotNew(t *testing.T) {
	open := with(func(t map[string]rows) { t["listening_ports"] = append(t["listening_ports"], port7680(svchost)) })
	closed := base()
	// Open on days 0 and 1, closed on 2, open again on 9.
	rep := analyze(day0.AddDate(0, 0, 10), nil, snap(0, open), snap(1, open), snap(2, closed), snap(9, open))
	if got := kindsOf(rep); strings.Contains(got, "new-listener") {
		t.Errorf("an established port that came back counted:\n%s", got)
	}
	// First seen on day 5: back on day 9 is within its first week.
	rep = analyze(day0.AddDate(0, 0, 10), nil, snap(0, closed), snap(5, open), snap(6, open), snap(7, closed), snap(9, open))
	if got := kindsOf(rep); strings.Count(got, "new-listener") != 2 {
		t.Errorf("a port first seen this week counted %d times, want 2:\n%s", strings.Count(got, "new-listener"), got)
	}
	// Established, then back with another program: from Temp it is a
	// temp-listener, elsewhere a new listener.
	other := func(path string) map[string]rows {
		return with(func(t map[string]rows) { t["listening_ports"] = append(t["listening_ports"], port7680(path)) })
	}
	rep = analyze(day0.AddDate(0, 0, 10), nil, snap(0, open), snap(1, open), snap(2, closed), snap(9, other(`C:\Users\x\AppData\Local\Temp\svchost.exe`)))
	if got := kindsOf(rep); !strings.Contains(got, "temp-listener") {
		t.Errorf("a port back with a program from Temp:\n%s", got)
	}
	rep = analyze(day0.AddDate(0, 0, 10), nil, snap(0, open), snap(1, open), snap(2, closed), snap(9, other(`C:\ProgramData\x\svchost.exe`)))
	if got := kindsOf(rep); !strings.Contains(got, "new-listener") {
		t.Errorf("a port back with another program:\n%s", got)
	}
}

// A known port that another program now holds counts, unless the program
// only moved within Program Files or System32.
func TestListenerProgramChange(t *testing.T) {
	ssh := func(path string) map[string]rows {
		return with(func(t map[string]rows) {
			t["listening_ports"] = append(t["listening_ports"], map[string]string{"port": "22", "protocol": "6", "address": "0.0.0.0", "process": "sshd.exe", "process_path": path})
		})
	}
	rep := analyze(day0.AddDate(0, 0, 2), nil, snap(0, ssh(`C:\Windows\System32\OpenSSH\sshd.exe`)), snap(1, ssh(`C:\Program Files\OpenSSH\sshd.exe`)))
	if got := kindsOf(rep); got != "" {
		t.Errorf("an update of the SSH server counted:\n%s", got)
	}
	rep = analyze(day0.AddDate(0, 0, 2), nil, snap(0, ssh(`C:\Program Files\OpenSSH\sshd.exe`)), snap(1, ssh(`C:\Windows\System32\Tasks\sshd.exe`)))
	if got := kindsOf(rep); !strings.Contains(got, "new-listener") || !strings.Contains(got, `now held by C:\Windows\System32\Tasks\sshd.exe`) {
		t.Errorf("another program behind port 22:\n%s", got)
	}
	rep = analyze(day0.AddDate(0, 0, 2), nil, snap(0, ssh(`C:\Program Files\OpenSSH\sshd.exe`)), snap(1, ssh(`C:\Users\x\AppData\Local\Temp\sshd.exe`)))
	if got := kindsOf(rep); !strings.Contains(got, "temp-listener") {
		t.Errorf("a program from Temp behind port 22:\n%s", got)
	}
}

func mbInstall(t map[string]rows) {
	t["security_products"] = rows{
		{"type": "Antivirus", "name": "Microsoft Defender Antivirus", "state": "Off", "signatures_up_to_date": "1"},
		{"type": "Antivirus", "name": "Malwarebytes", "state": "On", "signatures_up_to_date": "1"},
	}
	t["programs"] = rows{{"name": "Malwarebytes version 5.8.2.430", "version": "5.8.2.430", "publisher": "Malwarebytes"}}
	t["services"] = append(t["services"], map[string]string{"name": "MBAMService", "start_type": "AUTO_START"})
}

func defenderOn(t map[string]rows) {
	t["security_products"] = rows{{"type": "Antivirus", "name": "Microsoft Defender Antivirus", "state": "On", "signatures_up_to_date": "1"}}
	t["programs"] = rows{}
}

// Defender switching off counts less when the same comparison shows another
// antivirus installed; it counts in full whenever any part is missing.
func TestAntivirusHandover(t *testing.T) {
	before := with(defenderOn)
	rep := analyze(day0.AddDate(0, 0, 2), nil, snap(0, before), snap(1, with(mbInstall)))
	if got := kindsOf(rep); !strings.Contains(got, "av-handover") || strings.Contains(got, "protection") || !strings.Contains(got, "new-service") {
		t.Errorf("a real install:\n%s", got)
	}
	for name, spoil := range map[string]func(t map[string]rows){
		"no program installed":   func(t map[string]rows) { t["programs"] = rows{} },
		"no service added":       func(t map[string]rows) { t["services"] = base()["services"] },
		"signatures out of date": func(t map[string]rows) { t["security_products"][1]["signatures_up_to_date"] = "0" },
		"a name only like it": func(t map[string]rows) {
			t["security_products"][1]["name"] = "Malware"
		},
		"a Microsoft name": func(t map[string]rows) {
			t["security_products"][1]["name"] = "Microsoft Shield"
			t["programs"] = rows{{"name": "Microsoft Shield", "version": "1.0"}}
		},
	} {
		after := with(func(t map[string]rows) { mbInstall(t); spoil(t) })
		rep := analyze(day0.AddDate(0, 0, 2), nil, snap(0, before), snap(1, after))
		if got := kindsOf(rep); strings.Contains(got, "av-handover") || !strings.Contains(got, "protection") {
			t.Errorf("%s:\n%s", name, got)
		}
	}
	// The other antivirus already registered: nothing shows its install.
	was := with(func(t map[string]rows) {
		defenderOn(t)
		t["security_products"] = append(t["security_products"], map[string]string{"type": "Antivirus", "name": "Malwarebytes", "state": "On", "signatures_up_to_date": "1"})
	})
	rep = analyze(day0.AddDate(0, 0, 2), nil, snap(0, was), snap(1, with(mbInstall)))
	if got := kindsOf(rep); strings.Contains(got, "av-handover") {
		t.Errorf("an antivirus already there:\n%s", got)
	}
}

// What launches nothing, what an update leaves behind, and Windows' own
// tasks switched on and off are not programs set to start.
func TestAutostartNoise(t *testing.T) {
	note := with(func(t map[string]rows) {
		t["startup_items"] = rows{{"name": "StartupTNotiApp", "source": `HKEY_USERS\S-1-5-21-1\SOFTWARE\Microsoft\Windows\CurrentVersion\RunNotification`, "path": "1", "status": "enabled"}}
	})
	empty := with(func(t map[string]rows) { t["startup_items"] = rows{} })
	if got := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, empty), snap(1, note))); got != "" {
		t.Errorf("a RunNotification value counted:\n%s", got)
	}
	// An Edge update leaves a RunOnce entry in its new version's folder.
	edge := func(v string, runOnce bool) map[string]rows {
		return with(func(t map[string]rows) {
			t["programs"] = rows{{"name": "Microsoft Edge", "version": v}}
			t["startup_items"] = rows{}
			if runOnce {
				t["startup_items"] = rows{{"name": "msedge_cleanup_{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}", "source": `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`,
					"path": `C:\Program Files (x86)\Microsoft\Edge\Application\` + v + `\Installer\setup.exe`, "status": "enabled"}}
			}
		})
	}
	if got := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, edge("158.0.4370.45", false)), snap(1, edge("158.0.4370.61", true)))); got != "" {
		t.Errorf("an updater's RunOnce entry counted:\n%s", got)
	}
	if got := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, edge("158.0.4370.61", false)), snap(1, edge("158.0.4370.61", true)))); !strings.Contains(got, "new-autostart") {
		t.Errorf("a RunOnce entry with no update counted nothing:\n%s", got)
	}
	// Windows Update switches its own task on.
	task := func(enabled string) map[string]rows {
		return with(func(t map[string]rows) {
			t["scheduled_tasks"] = rows{{"path": `\Microsoft\Windows\UpdateOrchestrator\Schedule Work`, "action": `%systemroot%\system32\usoclient.exe`, "enabled": enabled, "hidden": "1"}}
		})
	}
	if got := kindsOf(analyze(day0.AddDate(0, 0, 3), nil, snap(0, task("0")), snap(1, task("0")), snap(2, task("1")))); got != "" {
		t.Errorf("Windows' own task switched on counted:\n%s", got)
	}
	// The same, with the whole action line as osquery gives it; a program
	// that climbs out of System32 still counts.
	line := func(action, enabled string) map[string]rows {
		return with(func(t map[string]rows) {
			t["scheduled_tasks"] = rows{{"path": `\Microsoft\Windows\UpdateOrchestrator\Schedule Scan`, "action": action, "enabled": enabled, "hidden": "1"}}
		})
	}
	const uso = ` C:\Windows\system32\usoclient.exe StartScan`
	if got := kindsOf(analyze(day0.AddDate(0, 0, 3), nil, snap(0, line(uso, "0")), snap(1, line(uso, "0")), snap(2, line(uso, "1")))); got != "" {
		t.Errorf("Windows' own task switched on, whole action line, counted:\n%s", got)
	}
	const up = ` C:\Windows\system32\..\..\Users\pat\run.exe StartScan`
	if got := kindsOf(analyze(day0.AddDate(0, 0, 3), nil, snap(0, line(up, "0")), snap(1, line(up, "0")), snap(2, line(up, "1")))); !strings.Contains(got, "new-autostart") {
		t.Errorf("a task climbing out of System32, switched on, counted nothing:\n%s", got)
	}
	// A task that was not there at the start and is switched on later counts.
	noTasks := with(func(t map[string]rows) { t["scheduled_tasks"] = rows{} })
	if got := kindsOf(analyze(day0.AddDate(0, 0, 3), nil, snap(0, noTasks), snap(1, task("0")), snap(2, task("1")))); !strings.Contains(got, "new-autostart") {
		t.Errorf("a task planted switched off, then switched on:\n%s", got)
	}
	// A task whose action the inventory does not name says so.
	com := with(func(t map[string]rows) {
		t["scheduled_tasks"] = rows{{"path": `\Planted`, "action": "", "enabled": "1", "hidden": "1"}}
	})
	if got := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, noTasks), snap(1, com))); !strings.Contains(got, "does not name") {
		t.Errorf("an empty action:\n%s", got)
	}
}

// whitehat's own tasks, registered again by an install, are not programs set
// to start; a task that only looks like one of them still is.
func TestWhitehatOwnTasks(t *testing.T) {
	const pf = `C:\Program Files\whitehat\whitehat.exe`
	tasks := rows{
		{"name": "whitehat live watch", "path": `\whitehat live watch`, "action": `C:\WINDOWS\system32\conhost.exe`, "enabled": "1", "hidden": "1"},
		{"name": "whitehat auto remediation", "path": `\whitehat auto remediation`, "action": pf, "enabled": "1", "hidden": "1"},
		{"name": "whitehat threat news", "path": `\whitehat threat news`, "action": "powershell.exe", "enabled": "1", "hidden": "1"},
	}
	marks := rows{
		{"kind": "version", "value": "0.3.56"},
		{"kind": "task", "task": "whitehat live watch", "own": "1"},
		{"kind": "task", "task": "whitehat auto remediation", "own": "1"},
		{"kind": "task", "task": "whitehat threat news", "own": "1"},
		{"kind": "problem", "task": "whitehat threat news", "code": "failed", "detail": "its last run ended with code 1"},
	}
	none := with(func(t map[string]rows) { t["scheduled_tasks"] = rows{} })
	state := func(change func(tasks, marks rows) (rows, rows)) map[string]rows {
		return with(func(t map[string]rows) {
			ts, ms := rows{}, rows{}
			for _, r := range tasks {
				ts = append(ts, copyRow(r))
			}
			for _, r := range marks {
				ms = append(ms, copyRow(r))
			}
			if change != nil {
				ts, ms = change(ts, ms)
			}
			t["scheduled_tasks"], t[SelfTable] = ts, ms
		})
	}
	if got := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, none), snap(1, state(nil)))); got != "" {
		t.Errorf("whitehat's own tasks counted:\n%s", got)
	}
	// osquery itself gives the whole action line: no working folder (so a
	// space first), the program and its arguments.
	full := func(ts, ms rows) (rows, rows) {
		ts[0]["action"] = ` C:\WINDOWS\system32\conhost.exe --headless powershell.exe -NoProfile -Command "& 'C:\Program Files\whitehat\whitehat.exe' watch -env 'C:\e'"`
		ts[1]["action"] = " " + pf + ` remediate -apply -auto -env "C:\e"`
		ts[2]["action"] = ` powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command "& 'C:\Program Files\whitehat\whitehat.exe' news -env 'C:\e'"`
		return ts, ms
	}
	if got := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, none), snap(1, state(full)))); got != "" {
		t.Errorf("whitehat's own tasks counted when read with osquery's whole action line:\n%s", got)
	}
	for name, c := range map[string]struct {
		change func(tasks, marks rows) (rows, rows)
		want   string
	}{
		"from an older whitehat, unmarked": {func(ts, ms rows) (rows, rows) {
			for _, m := range ms {
				delete(m, "own")
			}
			return ts, ms
		}, "whitehat threat news"},
		"no table at all": {func(ts, ms rows) (rows, rows) { return ts, nil }, "whitehat live watch"},
		"another copy": {func(ts, ms rows) (rows, rows) {
			return ts, append(ms, map[string]string{"kind": "problem", "task": "whitehat auto remediation", "code": "other-copy"})
		}, "whitehat auto remediation"},
		"a place anyone can write": {func(ts, ms rows) (rows, rows) {
			ts[1]["action"] = `C:\Users\pat\whitehat.exe`
			return ts, ms
		}, "whitehat auto remediation"},
		"a place anyone can write, in osquery's whole line": {func(ts, ms rows) (rows, rows) {
			ts[1]["action"] = ` C:\Users\pat\whitehat.exe remediate -apply -auto`
			return ts, ms
		}, "whitehat auto remediation"},
		"another program": {func(ts, ms rows) (rows, rows) {
			ts[2]["action"] = `C:\ProgramData\x\run.exe`
			return ts, ms
		}, "whitehat threat news"},
		"a folder of its own": {func(ts, ms rows) (rows, rows) {
			ts[0]["path"] = `\Microsoft\whitehat live watch`
			return ts, ms
		}, "whitehat live watch"},
		"a second task of the name": {func(ts, ms rows) (rows, rows) {
			return append(ts, map[string]string{"name": "whitehat live watch", "path": `\Sub\whitehat live watch`, "action": "powershell.exe", "enabled": "1"}), ms
		}, "whitehat live watch"},
		"a task the table does not mark": {func(ts, ms rows) (rows, rows) {
			return append(ts, map[string]string{"name": "whitehat helper", "path": `\whitehat helper`, "action": "powershell.exe", "enabled": "1"}), ms
		}, "whitehat helper"},
	} {
		got := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, none), snap(1, state(c.change))))
		if !strings.Contains(got, "new-autostart") || !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q counted, got:\n%s", name, c.want, got)
		}
	}
}

// Its jobs on Linux and macOS are not signs either, when its own table says
// that their files are as it makes them.
func TestWhitehatOwnJobs(t *testing.T) {
	const daemon = "/Library/LaunchDaemons/"
	state := func(own, file, source string) map[string]rows {
		return with(func(t map[string]rows) {
			if strings.HasSuffix(file, ".service") {
				t["services"] = append(t["services"], map[string]string{"id": file, "active_state": "active", "unit_file_state": "enabled"})
			} else {
				t["startup_items"] = rows{{"name": file, "source": source, "path": "/opt/whitehat/whitehat", "status": "enabled"}}
			}
			t[SelfTable] = rows{{"kind": "task", "task": "whitehat live watch", "own": own}}
		})
	}
	before := with(func(t map[string]rows) { t["startup_items"] = rows{} })
	for _, c := range []struct {
		own, file, source, want string
	}{
		{"1", "whitehat-live-watch.service", "", ""},
		{"1", "whitehat.live-watch.plist", daemon + "whitehat.live-watch.plist", ""},
		{"0", "whitehat-live-watch.service", "", "new-service"},
		{"0", "whitehat.live-watch.plist", daemon + "whitehat.live-watch.plist", "new-autostart"},
		{"1", "whitehat-helper.service", "", "new-service"},
		{"1", "whitehat-threat-news.service", "", "new-service"}, // the table does not mark that one
		{"1", "whitehat.live-watch.plist", "/Users/pat/Library/LaunchAgents/whitehat.live-watch.plist", "new-autostart"},
	} {
		got := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, before), snap(1, state(c.own, c.file, c.source))))
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%+v: got %q", c, got)
		}
	}
}

// A Mac's launch items count like the other programs that start by
// themselves: a new one is a small sign, whitehat's own are not, and the
// first reading of the list is no news.
func TestLaunchItems(t *testing.T) {
	const live = "/Library/LaunchDaemons/whitehat.live-watch.plist"
	item := func(path, program, disabled string) map[string]string {
		return map[string]string{"label": strings.TrimSuffix(path[strings.LastIndex(path, "/")+1:], ".plist"), "path": path, "program": program, "disabled": disabled}
	}
	state := func(items ...map[string]string) map[string]rows {
		return with(func(t map[string]rows) {
			t["launch_items"] = items
			t[SelfTable] = rows{{"kind": "task", "task": "whitehat live watch", "own": "1"}}
		})
	}
	old := item("/Library/LaunchDaemons/com.example.old.plist", "/Library/Example/old", "0")
	for name, c := range map[string]struct {
		before, after map[string]rows
		want          string
	}{
		"the list is read for the first time":   {with(func(map[string]rows) {}), state(old), ""},
		"nothing new":                           {state(old), state(old), ""},
		"a new agent":                           {state(old), state(old, item("/Users/pat/Library/LaunchAgents/com.example.new.plist", "/Users/pat/.local/new", "")), "new-autostart"},
		"a new one that is switched off":        {state(old), state(old, item("/Library/LaunchAgents/com.example.off.plist", "/opt/x/off", "1")), ""},
		"an old one that starts something else": {state(old), state(item("/Library/LaunchDaemons/com.example.old.plist", "/Users/Shared/other", "0")), "autostart"},
		"whitehat's own job":                    {state(old), state(old, item(live, "/opt/whitehat/whitehat", "0")), ""},
		"whitehat's notice":                     {state(old), state(old, item("/Library/LaunchAgents/whitehat.notice.plist", "/opt/whitehat/whitehat", "")), ""},
		"a notice that starts something else":   {state(old), state(old, item("/Library/LaunchAgents/whitehat.notice.plist", "/opt/other/whitehat", "")), "new-autostart"},
		"its name in a person's folder":         {state(old), state(old, item("/Users/pat/Library/LaunchAgents/whitehat.live-watch.plist", "/opt/whitehat/whitehat", "")), "new-autostart"},
	} {
		got := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, c.before), snap(1, c.after)))
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

// A job of whitehat's own that was changed shows in the look-back, once, and
// not a run that failed or a task that only should be registered again.
func TestWhitehatJobChanged(t *testing.T) {
	self := func(problems ...map[string]string) map[string]rows {
		return with(func(t map[string]rows) {
			t[SelfTable] = append(rows{{"kind": "task", "task": "whitehat agent round", "own": "1"}}, problems...)
		})
	}
	foreign := map[string]string{"kind": "problem", "task": "whitehat agent round", "code": "foreign", "detail": "/tmp/x.sh"}
	got := analyze(day0.AddDate(0, 0, 3), nil, snap(0, self()), snap(1, self(foreign)), snap(2, self(foreign)))
	if len(got.Signals) != 1 || got.Signals[0].Kind != "whitehat-job" || !strings.Contains(got.Signals[0].Detail, `"whitehat agent round" now starts no whitehat program (/tmp/x.sh)`) {
		t.Errorf("a changed job: %+v", got.Signals)
	}
	for _, code := range []string{"failed", "via-powershell", "battery"} {
		p := map[string]string{"kind": "problem", "task": "whitehat agent round", "code": code}
		if k := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, self()), snap(1, self(p)))); k != "" {
			t.Errorf("%s: %q", code, k)
		}
	}
	// The first snapshot with the table says nothing about a change.
	if k := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, with(func(map[string]rows) {})), snap(1, self(foreign)))); k != "" {
		t.Errorf("no table before: %q", k)
	}
}
func copyRow(r map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range r {
		out[k] = v
	}
	return out
}

// A Store app's rule that came with its update is not new; the rule of a
// newly installed app is.
func TestStoreRuleWithUpdate(t *testing.T) {
	rule := func(v string) map[string]string {
		return map[string]string{"name": "@{Microsoft.ZuneMusic_" + v + "_x64__8wekyb3d8bbwe?ms-resource://Microsoft.ZuneMusic/Resources/AppStoreName}", "protocol": "Any", "remote_addresses": "*", "action": "Allow"}
	}
	state := func(installed string, rules ...map[string]string) map[string]rows {
		return with(func(t map[string]rows) {
			t["programs"] = rows{}
			if installed != "" {
				t["programs"] = rows{{"name": "Microsoft.ZuneMusic", "version": installed}}
			}
			t["firewall_rules"] = rules
		})
	}
	if got := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, state("11.2609.11.0")), snap(1, state("11.2610.5.0", rule("11.2610.5.0"))))); got != "" {
		t.Errorf("the rule of an updated app counted:\n%s", got)
	}
	if got := kindsOf(analyze(day0.AddDate(0, 0, 2), nil, snap(0, state("")), snap(1, state("11.2610.5.0", rule("11.2610.5.0"))))); !strings.Contains(got, "firewall-allow") {
		t.Errorf("the rule of a new app counted nothing:\n%s", got)
	}
}

// The same live-watch warning twice on one day is one line; on two days, two.
func TestWatchWarningsOncePerDay(t *testing.T) {
	warn := func(h int) Alert {
		return Alert{At: day0.Add(time.Duration(h) * time.Hour), Host: "pc", Level: 2, Signs: []Sign{{Key: "service-path", What: "a service was installed from a temporary folder", Detail: "X runs C:\\Temp\\x.exe"}}}
	}
	rep := analyze(day0.AddDate(0, 0, 3), []Alert{warn(10), warn(2), warn(30)}, snap(0, base()))
	if len(rep.Signals) != 2 {
		t.Fatalf("signals:\n%s", kindsOf(rep))
	}
	if l := rep.Signals[0].Line(); !strings.Contains(l, "2 times that day, first at 10:00, last at 18:00 UTC") {
		t.Errorf("line = %q", l)
	}
	if rep.Signals[1].Times != 1 {
		t.Errorf("the next day's warning: %+v", rep.Signals[1])
	}
}

// A path that climbs out of a folder only administrators write is not in it.
func TestSystemPathClimbs(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\Program Files\whitehat\whitehat.exe`:      true,
		`C:\Windows\System32\OpenSSH\sshd.exe`:        true,
		`C:\Program Files\..\Users\pat\run.exe`:       false,
		`C:\Windows\System32\..\..\Users\pat\run.exe`: false,
		`C:\Program Files\. . .\..\Users\pat\run.exe`: false,
		`C:\Program Files\x\... \run.exe`:             false,
		`C:/Program Files/../ProgramData/x/run.exe`:   false,
		`C:\Program Files\app..v2\run.exe`:            true,
	} {
		if got := SystemPath(p); got != want {
			t.Errorf("SystemPath(%q) = %v, want %v", p, got, want)
		}
	}
}

// whitehat's own page for the phone and its decoy port are not signs; a
// program that only carries the name, from anywhere else, still is.
func TestOwnListener(t *testing.T) {
	for _, c := range []struct {
		process string
		paths   string
		want    bool
	}{
		{"whitehat.exe", `C:\Program Files\whitehat\whitehat.exe`, true},
		{"WHITEHAT.EXE", `C:\Program Files\whitehat\whitehat.exe`, true},
		{"whitehat.exe", `C:\Users\Public\whitehat.exe`, false},
		{"whitehat.exe", "", false},
		{"sshd.exe", `C:\Program Files\OpenSSH\sshd.exe`, false},
	} {
		var fresh []string
		if c.paths != "" {
			fresh = append(fresh, c.paths)
		}
		if got := ownListener(c.process, fresh); got != c.want {
			t.Errorf("ownListener(%q, %q) = %v, want %v", c.process, c.paths, got, c.want)
		}
	}
}
