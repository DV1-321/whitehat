package watch

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type rows = []map[string]string

// snap builds a live snapshot of a quiet Windows computer, then applies the
// given tables on top.
func snap(over map[string]snapshot.Table) *snapshot.Snapshot {
	s := &snapshot.Snapshot{Host: "pc", Platform: "windows", Tables: map[string]snapshot.Table{
		"admins":            {Rows: rows{{"username": "alex", "groupname": "Administrators"}}},
		"listening_ports":   {Rows: rows{{"port": "445", "address": "0.0.0.0", "process_path": `C:\Windows\System32\svchost.exe`}}},
		"security_products": {Rows: rows{{"type": "Antivirus", "name": "Microsoft Defender", "state": "On"}}},
		"live_defender":     {},
		"live_security":     {},
		"live_system":       {},
		"live_services":     {},
	}}
	for k, v := range over {
		s.Tables[k] = v
	}
	return s
}

func keys(r Result) string {
	var k []string
	for _, s := range r.Signs {
		k = append(k, s.Key)
	}
	return strings.Join(k, ",")
}

func TestCheck(t *testing.T) {
	w := &Watcher{}
	if r := w.Check(snap(nil), t0); r.Level != 0 || len(r.Signs) != 0 || len(r.Notes) != 0 {
		t.Fatalf("a quiet computer: %+v", r)
	}
	cleared := snapshot.Table{Rows: rows{{"eventid": "104", "n": "1"}}}
	// One sign is a warning and no response.
	r := w.Check(snap(map[string]snapshot.Table{"live_system": cleared}), t0.Add(time.Minute))
	if r.Level != 1 || keys(r) != "log-cleared" || r.Respond || len(r.New) != 1 {
		t.Fatalf("one sign: %+v", r)
	}
	// The same sign on the next check is not reported as new again.
	if r = w.Check(snap(map[string]snapshot.Table{"live_system": cleared}), t0.Add(2*time.Minute)); len(r.New) != 0 || r.Level != 1 {
		t.Fatalf("repeat: %+v", r)
	}
	// A new administrator on top of it: two different signs, respond once.
	two := map[string]snapshot.Table{"live_system": cleared,
		"admins": {Rows: rows{{"username": "alex"}, {"username": "support\x1b[2J"}}}}
	r = w.Check(snap(two), t0.Add(3*time.Minute))
	if r.Level != 2 || !r.Respond || keys(r) != "log-cleared,new-admin" {
		t.Fatalf("two signs: %+v", r)
	}
	if strings.ContainsRune(r.Signs[1].Detail, 0x1b) {
		t.Error("control characters from the host must not reach the terminal or the log")
	}
	if r = w.Check(snap(two), t0.Add(4*time.Minute)); r.Level != 2 || r.Respond {
		t.Fatalf("the watch must respond once per incident: %+v", r)
	}
	// After the window the account is part of the known state; when all signs
	// are gone the watch is ready to respond again.
	late := t0.Add(3*time.Minute + Window + time.Minute)
	if r = w.Check(snap(map[string]snapshot.Table{"admins": two["admins"]}), late); r.Level != 0 {
		t.Fatalf("after the window: %+v", r)
	}
	r = w.Check(snap(map[string]snapshot.Table{"live_system": cleared,
		"live_security": {Rows: rows{{"eventid": "4625", "n": "40"}}}}), late.Add(time.Minute))
	if r.Level != 2 || !r.Respond {
		t.Fatalf("a second incident: %+v", r)
	}
}

func TestSigns(t *testing.T) {
	svc := `{"EventData":{"ServiceName":"upd","ImagePath":"C:\\Users\\x\\AppData\\Local\\Temp\\u.exe"}}`
	ok := `{"EventData":{"ServiceName":"good","ImagePath":"C:\\Program Files\\Good\\g.exe"}}`
	cases := map[string]struct {
		over map[string]snapshot.Table
		want string
	}{
		"malware handled":   {map[string]snapshot.Table{"live_defender": {Rows: rows{{"eventid": "1116", "n": "1"}, {"eventid": "1117", "n": "1"}}}}, ""},
		"malware not fixed": {map[string]snapshot.Table{"live_defender": {Rows: rows{{"eventid": "1116", "n": "1"}, {"eventid": "1118", "n": "1"}}}}, "malware"},
		"defender off":      {map[string]snapshot.Table{"live_defender": {Rows: rows{{"eventid": "5001", "n": "1"}}}}, "protection-off"},
		"defender off, other antivirus on": {map[string]snapshot.Table{"live_defender": {Rows: rows{{"eventid": "5001", "n": "1"}}},
			"security_products": {Rows: rows{{"type": "Antivirus", "name": "Malwarebytes", "state": "On"}}}}, ""},
		"another antivirus could not remove it": {map[string]snapshot.Table{"live_antivirus": {Rows: rows{
			{"channel": "Application", "source": "Kaspersky Endpoint Security", "eventid": "302", "n": "1"},
			{"channel": "Application", "source": "Kaspersky Endpoint Security", "eventid": "312", "n": "1"}}}}, "malware"},
		"another antivirus removed it": {map[string]snapshot.Table{"live_antivirus": {Rows: rows{
			{"channel": "Kaspersky Event Log", "source": "KES", "eventid": "302", "n": "1"},
			{"channel": "Kaspersky Event Log", "source": "KES", "eventid": "307", "n": "1"}}}}, ""},
		"security log cleared":  {map[string]snapshot.Table{"live_security": {Rows: rows{{"eventid": "1102", "n": "1"}}}}, "log-cleared"},
		"a few failed sign-ins": {map[string]snapshot.Table{"live_security": {Rows: rows{{"eventid": "4625", "n": "5"}}}}, ""},
		"service from temp":     {map[string]snapshot.Table{"live_services": {Rows: rows{{"data": svc}, {"data": ok}}}}, "service-path"},
		"normal service":        {map[string]snapshot.Table{"live_services": {Rows: rows{{"data": ok}}}}, ""},
	}
	for name, c := range cases {
		w := &Watcher{}
		if got := keys(w.Check(snap(c.over), t0)); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}

	// State present when the watch starts is the baseline, not a sign. A
	// listener from a temporary folder that appears later is one; a loopback
	// one is not.
	w := &Watcher{}
	tmp := map[string]string{"port": "4444", "address": "0.0.0.0", "process_path": `C:\Users\x\AppData\Local\Temp\a.exe`}
	if r := w.Check(snap(map[string]snapshot.Table{"listening_ports": {Rows: rows{tmp}}}), t0); len(r.Signs) != 0 {
		t.Fatalf("baseline: %+v", r)
	}
	other := map[string]string{"port": "5555", "address": "0.0.0.0", "process_path": `C:\Windows\Temp\b.exe`}
	local := map[string]string{"port": "6666", "address": "127.0.0.1", "process_path": `C:\Windows\Temp\c.exe`}
	if r := w.Check(snap(map[string]snapshot.Table{"listening_ports": {Rows: rows{tmp, other, local}}}), t0.Add(time.Minute)); keys(r) != "temp-listener" || !strings.Contains(r.Signs[0].Detail, "5555") || strings.Contains(r.Signs[0].Detail, "6666") {
		t.Fatalf("new listener: %+v", r)
	}

	// A table that could not be read is said, and is never taken as "empty":
	// otherwise everyone would look new on the next good read.
	w = &Watcher{}
	r := w.Check(snap(map[string]snapshot.Table{"admins": {Error: "denied"}, "live_security": {Error: "denied"}}), t0)
	if len(r.Notes) != 2 || len(r.Signs) != 0 {
		t.Fatalf("unreadable: %+v", r)
	}
	if r = w.Check(snap(nil), t0.Add(time.Minute)); len(r.Signs) != 0 {
		t.Fatalf("first good read is the baseline: %+v", r)
	}
}

// TestRun drives the loop with two signs and checks the response under each
// charter setting.
// A decoy touched, or a temporary-folder program set to start by itself,
// while the watch runs is a sign; what was already so at the start is not.
func TestDecoyAndAutostartSigns(t *testing.T) {
	state := func(decoy, item string) *snapshot.Snapshot {
		items := rows{{"name": "OneDrive", "path": `C:\Program Files\OneDrive\OneDrive.exe`, "status": "enabled"}}
		if item != "" {
			items = append(items, map[string]string{"name": "helper", "path": item, "status": "enabled"})
		}
		return snap(map[string]snapshot.Table{
			"decoys":        {Rows: rows{{"path": `C:\docs\passwords-backup.txt`, "status": decoy}, {"path": `C:\docs\old.csv`, "status": "missing"}}},
			"startup_items": {Rows: items},
		})
	}
	w := &Watcher{}
	if r := w.Check(state("intact", ""), t0); r.Level != 0 {
		t.Fatalf("at the start: %+v", r)
	}
	r := w.Check(state("changed", ""), t0.Add(time.Minute))
	if keys(r) != "decoy-touched" || r.Level != 1 || !strings.Contains(r.Signs[0].Detail, "passwords-backup.txt (changed)") || strings.Contains(r.Signs[0].Detail, "old.csv") {
		t.Fatalf("decoy changed: %+v", r)
	}
	r = w.Check(state("changed", `C:\Users\x\AppData\Local\Temp\h.exe`), t0.Add(2*time.Minute))
	if keys(r) != "temp-autostart,decoy-touched" || r.Level != 2 || !r.Respond {
		t.Fatalf("both: %s level %d respond %v", keys(r), r.Level, r.Respond)
	}
	// A computer with no decoys planted gets no note about them.
	if r := (&Watcher{}).Check(snap(nil), t0); len(r.Notes) != 0 {
		t.Errorf("notes = %v", r.Notes)
	}
}

// A Mac's launch items are compared with their own state at the start, apart
// from the startup items: what was there then is no sign, and one that starts
// from a temporary folder later is one sign with the startup items'.
func TestLaunchItemSigns(t *testing.T) {
	state := func(launch ...map[string]string) *snapshot.Snapshot {
		return snap(map[string]snapshot.Table{
			"startup_items": {Rows: rows{{"name": "old", "path": "/private/tmp/old.plist", "status": "enabled"}}},
			"launch_items":  {Rows: launch},
		})
	}
	first := map[string]string{"label": "com.example.first", "program": "/Users/Shared/first", "disabled": "0"}
	w := &Watcher{}
	if r := w.Check(state(first), t0); r.Level != 0 {
		t.Fatalf("at the start: %+v", r)
	}
	if r := w.Check(state(first, map[string]string{"label": "com.example.off", "program": "/private/tmp/off", "disabled": "1"},
		map[string]string{"label": "com.example.fine", "program": "/Library/Example/fine"}), t0.Add(time.Minute)); r.Level != 0 {
		t.Fatalf("what was there at the start, one switched off and one in a normal folder: %+v", r)
	}
	r := w.Check(state(first, map[string]string{"label": "com.example.new", "program": "/private/tmp/run.sh"}), t0.Add(2*time.Minute))
	if keys(r) != "temp-autostart" || !strings.Contains(r.Signs[0].Detail, "com.example.new runs /private/tmp/run.sh") || strings.Contains(r.Signs[0].Detail, "first") || strings.Contains(r.Signs[0].Detail, "old") {
		t.Fatalf("a new launch item from a temporary folder: %+v", r)
	}
}

func TestRun(t *testing.T) {
	attack := snap(map[string]snapshot.Table{
		"live_system":   {Rows: rows{{"eventid": "104", "n": "1"}}},
		"live_security": {Rows: rows{{"eventid": "4625", "n": "99"}}},
	})
	cases := []struct {
		name, mode    string
		elevated, dry bool
		isolateErr    error
		wantCut       bool
		wantAction    string
		wantNotify    string
	}{
		{name: "off", mode: "off", elevated: true, wantAction: "alert only: the charter says emergency_isolation: off", wantNotify: "alert"},
		{name: "allowed is for people only", mode: "allowed", elevated: true, wantAction: "alert only", wantNotify: "alert"},
		{name: "auto", mode: "auto", elevated: true, wantCut: true, wantAction: "cut this computer off the network", wantNotify: "cut"},
		{name: "auto, not administrator", mode: "auto", wantAction: "not running as administrator", wantNotify: "alert"},
		{name: "auto, dry run", mode: "auto", elevated: true, dry: true, wantAction: "dry run"},
		{name: "auto, failed", mode: "auto", elevated: true, isolateErr: errors.New("denied"), wantCut: true, wantAction: "failed: denied", wantNotify: "alert"},
	}
	for _, c := range cases {
		env := t.TempDir()
		cut, notified := false, ""
		var out bytes.Buffer
		err := Run(context.Background(), Options{
			Env: env, Host: "pc", Once: true, DryRun: c.dry, Elevated: c.elevated, Out: &out,
			Now:     func() time.Time { return t0 },
			Collect: func(context.Context) (*snapshot.Snapshot, error) { return attack, nil },
			Rules:   func() (charter.Rules, error) { return charter.Rules{EmergencyIsolation: c.mode}, nil },
			Isolate: func(context.Context) error { cut = true; return c.isolateErr },
			Notify: func(isolated bool) {
				notified = map[bool]string{true: "cut", false: "alert"}[isolated]
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		alerts := Alerts(env, 10)
		if len(alerts) != 1 || alerts[0].Level != 2 || !strings.Contains(alerts[0].Action, c.wantAction) {
			t.Errorf("%s: alerts %+v", c.name, alerts)
		}
		if cut != c.wantCut || notified != c.wantNotify {
			t.Errorf("%s: cut=%v notified=%q", c.name, cut, notified)
		}
		st, ok := LoadStatus(env)
		if !ok || st.Level != 2 || st.Isolation != c.mode || st.Running(t0.Add(time.Minute)) {
			t.Errorf("%s: status %+v", c.name, st)
		}
		if st.Once = false; !st.Running(t0.Add(time.Minute)) || st.Running(t0.Add(time.Hour)) {
			t.Errorf("%s: status %+v", c.name, st)
		}
	}

	// A check that fails changes nothing and is recorded in the heartbeat.
	env := t.TempDir()
	var out bytes.Buffer
	err := Run(context.Background(), Options{Env: env, Host: "pc", Once: true, Elevated: true, Out: &out,
		Now:     func() time.Time { return t0 },
		Collect: func(context.Context) (*snapshot.Snapshot, error) { return nil, errors.New("osquery missing") },
		Rules:   func() (charter.Rules, error) { return charter.Rules{EmergencyIsolation: "auto"}, nil },
		Isolate: func(context.Context) error { t.Error("must not isolate when the check failed"); return nil },
	})
	if st, _ := LoadStatus(env); err == nil || st.Error == "" || len(Alerts(env, 1)) != 0 {
		t.Errorf("failed check: err=%v status=%+v", err, st)
	}
	var b bytes.Buffer
	PrintStatus(&b, env, t0.Add(time.Hour))
	if !strings.Contains(b.String(), "NOT running") {
		t.Errorf("status text: %s", b.String())
	}
}

// A watch that starts after a long silence notes the time nothing looked,
// carries older gaps on, and forgets those older than seven days.
func TestGaps(t *testing.T) {
	env := t.TempDir()
	old := Status{At: t0.Add(-40 * time.Minute), Host: "pc", Interval: 60, Gaps: []Gap{
		{From: t0.Add(-30 * time.Hour), To: t0.Add(-29 * time.Hour)},
		{From: t0.Add(-9 * 24 * time.Hour), To: t0.Add(-8 * 24 * time.Hour)},
	}}
	if err := saveStatus(env, old); err != nil {
		t.Fatal(err)
	}
	run := func(now time.Time) Status {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var out bytes.Buffer
		if err := Run(ctx, Options{Env: env, Host: "pc", Interval: time.Minute, Out: &out,
			Now:     func() time.Time { return now },
			Collect: func(context.Context) (*snapshot.Snapshot, error) { return snap(nil), nil },
			Rules:   func() (charter.Rules, error) { return charter.Rules{}, nil },
		}); err != nil {
			t.Fatal(err)
		}
		st, _ := LoadStatus(env)
		return st
	}
	st := run(t0)
	if len(st.Gaps) != 2 || !st.Gaps[1].From.Equal(old.At) || !st.Gaps[1].To.Equal(t0) {
		t.Fatalf("gaps %+v", st.Gaps)
	}
	// Two minutes later is no gap.
	if st = run(t0.Add(2 * time.Minute)); len(st.Gaps) != 2 {
		t.Fatalf("a short pause counted: %+v", st.Gaps)
	}
}

const (
	decoyFile = `C:\Users\dana\Documents\bank-logins.csv`
	defender  = `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25010.11-0\MsMpEng.exe`
	malware   = `C:\Program Files\Malwarebytes\Anti-Malware\MBAMService.exe`
)

func decoyRead(program string) map[string]string {
	return map[string]string{"datetime": "2026-12-01T12:00:30.0000000Z", "path": decoyFile, "program": program, "pid": "0x1a2c", "access": "0x1"}
}

func decoySignIn(id, source string) map[string]string {
	return map[string]string{"datetime": "2026-12-01T12:00:30.0000000Z", "eventid": id, "account": "svc_backup", "source": source}
}

// A decoy that is read, or a sign-in attempt on the decoy account, is an
// alarm by itself, once in 30 minutes. It is still one sign: level 1, and no
// response that could cut the network.
func TestTripwires(t *testing.T) {
	quiet := map[string]snapshot.Table{"live_decoy_reads": {Rows: rows{}}, "live_decoy_signins": {Rows: rows{}}}
	read := map[string]snapshot.Table{"live_decoy_reads": {Rows: rows{decoyRead(`C:\Tools\grab.exe`), decoyRead(`C:\Tools\grab.exe`)}}, "live_decoy_signins": {Rows: rows{}}}
	w := &Watcher{}
	if r := w.Check(snap(quiet), t0); r.Level != 0 || len(r.Alarm) != 0 || len(r.Notes) != 0 {
		t.Fatalf("quiet: %+v", r)
	}
	r := w.Check(snap(read), t0.Add(time.Minute))
	if keys(r) != "decoy-read" || r.Level != 1 || r.Respond || strings.Join(r.Alarm, ",") != "decoy-read" || r.Signs[0].Detail != decoyFile+` read by C:\Tools\grab.exe` {
		t.Fatalf("one read: %+v", r)
	}
	// The event stays in the 30-minute window: the same sign, no second alarm.
	if r = w.Check(snap(read), t0.Add(2*time.Minute)); r.Level != 1 || len(r.Alarm) != 0 || len(r.New) != 0 {
		t.Fatalf("repeat: %+v", r)
	}
	// Still (or again) there after the window: the owner is told again, and
	// it is still not a response.
	if r = w.Check(snap(read), t0.Add(2*time.Minute+Window)); strings.Join(r.Alarm, ",") != "decoy-read" || r.Respond || r.Level != 1 {
		t.Fatalf("after the window: %+v", r)
	}

	// The virus scanners and the indexer: said, and neither a sign nor an alarm.
	w = &Watcher{}
	r = w.Check(snap(map[string]snapshot.Table{"live_decoy_reads": {Rows: rows{decoyRead(defender), decoyRead(malware), decoyRead(`C:\Windows\System32\SearchProtocolHost.exe`)}}}), t0)
	if r.Level != 0 || len(r.Signs) != 0 || len(r.Alarm) != 0 || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "(3 in 30 minutes)") {
		t.Fatalf("scanner reads: %+v", r)
	}
	// A program that only has the scanner's name, somewhere else, is an alarm.
	r = w.Check(snap(map[string]snapshot.Table{"live_decoy_reads": {Rows: rows{decoyRead(defender), decoyRead(`C:\Users\dana\AppData\Local\Temp\MsMpEng.exe`), {"marker": "limit", "n": "200"}}}}), t0.Add(time.Minute))
	if keys(r) != "decoy-read" || len(r.Alarm) != 1 || len(r.Notes) != 2 || strings.Contains(r.Signs[0].Detail, "Platform") {
		t.Fatalf("a look-alike: %+v", r)
	}

	r = (&Watcher{}).Check(snap(map[string]snapshot.Table{"live_decoy_reads": {Rows: rows{decoyRead(malware), decoyRead(`C:\Users\dana\AppData\Local\Temp\MBAMService.exe`)}}}), t0)
	if keys(r) != "decoy-read" || len(r.Alarm) != 1 || strings.Contains(r.Signs[0].Detail, "Anti-Malware") {
		t.Fatalf("a look-alike of Malwarebytes: %+v", r)
	}

	// Sign-ins on the decoy account. A failed one is enough.
	w = &Watcher{}
	r = w.Check(snap(map[string]snapshot.Table{"live_decoy_signins": {Rows: rows{decoySignIn("4625", "192.0.2.7"), decoySignIn("4625", "192.0.2.7"), decoySignIn("4722", "")}}}), t0)
	if keys(r) != "decoy-signin" || r.Level != 1 || strings.Join(r.Alarm, ",") != "decoy-signin" ||
		r.Signs[0].Detail != "svc_backup: failed sign-in from 192.0.2.7; svc_backup: the account was enabled" {
		t.Fatalf("sign-in: %+v", r)
	}
	// Host text in a detail is cleaned like every other.
	r = (&Watcher{}).Check(snap(map[string]snapshot.Table{"live_decoy_reads": {Rows: rows{decoyRead("C:\\x\x1b[2J.exe")}}}), t0)
	if len(r.Signs) != 1 || strings.ContainsRune(r.Signs[0].Detail, 0x1b) {
		t.Fatalf("control characters: %+v", r)
	}
	// Unreadable is said, and is not "none".
	r = (&Watcher{}).Check(snap(map[string]snapshot.Table{"live_decoy_reads": {Error: "denied"}, "live_decoy_signins": {Error: "denied"}}), t0)
	if len(r.Notes) != 2 || len(r.Signs) != 0 {
		t.Fatalf("unreadable: %+v", r)
	}
	// Both tripwires are two different signs, as any two signs are.
	r = (&Watcher{}).Check(snap(map[string]snapshot.Table{"live_decoy_reads": read["live_decoy_reads"], "live_decoy_signins": {Rows: rows{decoySignIn("4625", "")}}}), t0)
	if r.Level != 2 || !r.Respond || len(r.Alarm) != 2 {
		t.Fatalf("both: %+v", r)
	}
	for k := range tripwires {
		if What(k) == "" {
			t.Errorf("no words for %s", k)
		}
	}
}

// One tripped decoy tells the owner and never cuts the network, whatever the
// charter says. With a second, different sign the rule of two applies as it
// always did.
func TestRunTripwire(t *testing.T) {
	trip := snap(map[string]snapshot.Table{"live_decoy_reads": {Rows: rows{decoyRead(`C:\Tools\grab.exe`)}}})
	both := snap(map[string]snapshot.Table{"live_decoy_reads": {Rows: rows{decoyRead(`C:\Tools\grab.exe`)}}, "live_system": {Rows: rows{{"eventid": "104", "n": "1"}}}})
	cases := []struct {
		name, mode string
		s          *snapshot.Snapshot
		dry        bool
		wantCut    bool
		wantAway   string
		wantBox    string
		wantAction string
		wantLevel  int
	}{
		{name: "one trip, auto", mode: "auto", s: trip, wantAway: "alert", wantBox: "alert", wantAction: "alarm: a decoy was tripped", wantLevel: 1},
		{name: "one trip, off", mode: "off", s: trip, wantAway: "alert", wantBox: "alert", wantAction: "The network was not cut", wantLevel: 1},
		{name: "one trip, dry run", mode: "auto", s: trip, dry: true, wantAction: "dry run", wantLevel: 1},
		{name: "a trip and another sign, auto", mode: "auto", s: both, wantCut: true, wantAway: "cut", wantBox: "cut", wantAction: "cut this computer off the network", wantLevel: 2},
		{name: "a trip and another sign, off", mode: "off", s: both, wantAway: "alert", wantBox: "alert", wantAction: "alert only", wantLevel: 2},
	}
	word := map[bool]string{true: "cut", false: "alert"}
	for _, c := range cases {
		env := t.TempDir()
		cut, away, box, aways := false, "", "", 0
		var out bytes.Buffer
		err := Run(context.Background(), Options{
			Env: env, Host: "pc", Once: true, DryRun: c.dry, Elevated: true, Out: &out,
			Now:     func() time.Time { return t0 },
			Collect: func(context.Context) (*snapshot.Snapshot, error) { return c.s, nil },
			Rules:   func() (charter.Rules, error) { return charter.Rules{EmergencyIsolation: c.mode}, nil },
			Isolate: func(context.Context) error { cut = true; return nil },
			Notify:  func(isolated bool) { box = word[isolated] },
			Away:    func(isCut bool) { away = word[isCut]; aways++ },
		})
		if err != nil {
			t.Fatal(err)
		}
		alerts := Alerts(env, 10)
		if len(alerts) != 1 || alerts[0].Level != c.wantLevel || !strings.Contains(alerts[0].Action, c.wantAction) || strings.Join(alerts[0].Alarm, ",") != "decoy-read" {
			t.Errorf("%s: alerts %+v", c.name, alerts)
		}
		if cut != c.wantCut || away != c.wantAway || box != c.wantBox || aways > 1 {
			t.Errorf("%s: cut=%v away=%q (%d) box=%q", c.name, cut, away, aways, box)
		}
	}

}

// An antivirus other than Defender that stops reporting its protection on,
// with none on in its place, is a sign once it has been off for avOffGrace:
// Defender's own log does not see it.
func TestOtherAntivirusOff(t *testing.T) {
	av := func(mb string) map[string]snapshot.Table {
		return map[string]snapshot.Table{"security_products": {Rows: rows{
			{"type": "Antivirus", "name": "Malwarebytes", "state": mb},
			{"type": "Antivirus", "name": "Microsoft Defender Antivirus", "state": "Off"},
		}}}
	}
	w := &Watcher{}
	steps := []struct {
		at    time.Duration
		state string
		want  string
	}{
		{0, "On", ""},
		{time.Minute, "Off", ""},     // off: the grace starts
		{2 * time.Minute, "On", ""},  // back on as it finished updating
		{3 * time.Minute, "Off", ""}, // off again: the grace starts again
		{5 * time.Minute, "Off", ""}, // two minutes: still within it
		{6 * time.Minute, "Off", "protection-off"},
		{7 * time.Minute, "On", ""},
	}
	for _, st := range steps {
		r := w.Check(snap(av(st.state)), t0.Add(st.at))
		if got := keys(r); got != st.want {
			t.Fatalf("at %v (%s): signs %q, want %q", st.at, st.state, got, st.want)
		}
		if st.want != "" && r.Signs[0].Detail != "Malwarebytes no longer reports its protection on, and no antivirus is on" {
			t.Errorf("detail %q", r.Signs[0].Detail)
		}
	}
	// None on since the watch started is the assessment's to say, not a sign.
	w = &Watcher{}
	for i := 0; i < 3; i++ {
		if r := w.Check(snap(av("Off")), t0.Add(time.Duration(i)*5*time.Minute)); len(r.Signs) != 0 {
			t.Fatalf("never on: %+v", r)
		}
	}
	// Defender's own log and the list together give one sign, not two.
	w = &Watcher{}
	w.Check(snap(av("On")), t0)
	w.Check(snap(av("Off")), t0.Add(time.Minute))
	off := av("Off")
	off["live_defender"] = snapshot.Table{Rows: rows{{"eventid": "5001", "n": "1"}}}
	if r := w.Check(snap(off), t0.Add(5*time.Minute)); keys(r) != "protection-off" {
		t.Fatalf("one sign: %+v", r)
	}
}
