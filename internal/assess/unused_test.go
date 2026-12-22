package assess

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
	"whitehat/internal/usage"
)

// unusedRun assesses the fixture environment with winbox's newest inventory
// given the tables in tables, and the record l.
func unusedRun(t *testing.T, tables map[string][]map[string]string, l *usage.Ledger, closed []int, history map[string][]*snapshot.Snapshot) (map[string]Finding, map[string]Check) {
	t.Helper()
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	if err != nil {
		t.Fatal(err)
	}
	w := *snaps["winbox"]
	w.Tables = map[string]snapshot.Table{}
	for k, v := range snaps["winbox"].Tables {
		w.Tables[k] = v
	}
	for k, rows := range tables {
		w.Tables[k] = snapshot.Table{Rows: rows}
	}
	snaps["winbox"] = &w
	res := Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), PortUse: l, Closed: closed, History: history, Now: Now})
	out := map[string]Finding{}
	for _, f := range res.Findings {
		if strings.HasPrefix(f.Key, "unused/") {
			out[f.Key] = f
		}
	}
	checks := map[string]Check{}
	for _, ch := range res.Checks {
		if ch.Host == "winbox" && (ch.Name == "ports nobody uses" || ch.Name == "administrators nobody uses") {
			checks[ch.Name] = ch
		}
	}
	return out, checks
}

func listenRow(port int, addr, proc string) map[string]string {
	return map[string]string{"port": strconv.Itoa(port), "protocol": "6", "address": addr, "process": proc, "process_path": `C:\Windows\` + proc}
}

func TestUnusedPorts(t *testing.T) {
	since := Now.Add(-40 * 24 * time.Hour)
	port := func(n int, used time.Time) usage.Port {
		return usage.Port{Port: n, First: since, Seen: Now.Add(-time.Minute), Used: used, From: "192.0.2.30", Checks: 40000, Days: 38}
	}
	l := &usage.Ledger{Host: "winbox", Since: since, At: Now.Add(-time.Minute), Checks: 40000, File: "port-use.json",
		Ports: []usage.Port{
			port(445, time.Time{}),
			port(135, time.Time{}),
			port(3389, Now.Add(-2*24*time.Hour)), // used two days ago
			port(5357, Now.Add(-35*24*time.Hour)),
			port(7680, time.Time{}),
			{Port: 8443, First: Now.Add(-3 * 24 * time.Hour), Seen: Now, Checks: 4000, Days: 3}, // too new
			port(2869, time.Time{}),
		}}
	tables := map[string][]map[string]string{
		"listening_ports": {
			listenRow(445, "0.0.0.0", "System"), listenRow(445, "::", "System"),
			listenRow(3389, "0.0.0.0", "svchost.exe"),
			listenRow(135, "0.0.0.0", "svchost.exe"),
			listenRow(5357, "0.0.0.0", "System"),
			listenRow(7680, "0.0.0.0", "svchost.exe"),
			listenRow(8443, "0.0.0.0", "app.exe"),
			listenRow(2869, "0.0.0.0", "System"),
			listenRow(47600, "127.0.0.1", "whitehat.exe"),
			listenRow(23, "0.0.0.0", "whitehat.exe"), // the decoy port
			listenRow(49664, "0.0.0.0", "lsass.exe"),
		},
		"connections": {},
	}
	// A kept inventory from last week saw a connection to 2869.
	old := &snapshot.Snapshot{Host: "winbox", Platform: "windows", CollectedAt: Now.Add(-7 * 24 * time.Hour), File: "old.json",
		Tables: map[string]snapshot.Table{
			"listening_ports": {Rows: []map[string]string{listenRow(2869, "0.0.0.0", "System")}},
			"connections":     {Rows: []map[string]string{{"protocol": "6", "local_address": "192.0.2.10", "local_port": "2869", "remote_address": "192.0.2.44", "remote_port": "50000"}}},
		}}
	got, checks := unusedRun(t, tables, l, []int{7680}, map[string][]*snapshot.Snapshot{"winbox": {old}})

	smb, ok := got["unused/winbox/port-tcp-445"]
	if !ok || smb.Severity != "medium" || len(smb.Fixes) != 1 || smb.Fixes[0].Kind != "port-close" || smb.Fixes[0].Target != "tcp/445" ||
		!strings.Contains(smb.Detail, "Windows file sharing") || !strings.Contains(smb.Recommendation, "Undo removes the rule") {
		t.Errorf("445: %+v", smb)
	}
	// Windows opens 135 by itself on every computer: unused, it is a small
	// matter beside 445.
	if f, ok := got["unused/winbox/port-tcp-135"]; !ok || f.Severity != "low" || !strings.Contains(f.Detail, "remote procedure calls") {
		t.Errorf("135: %+v", f)
	}
	if f, ok := got["unused/winbox/port-tcp-5357"]; !ok || f.Severity != "low" || !strings.Contains(f.Detail, "192.0.2.30") {
		t.Errorf("5357: %+v", f)
	}
	for _, k := range []string{"3389", "8443", "47600", "23", "49664", "7680", "2869"} {
		if _, ok := got["unused/winbox/port-tcp-"+k]; ok {
			t.Errorf("port %s has a finding", k)
		}
	}
	ch := checks["ports nobody uses"]
	if ch.Status != "fail" || !strings.Contains(ch.Note, "445, 135, 5357") || !strings.Contains(ch.Note, "closed to other computers by whitehat: 7680") {
		t.Errorf("check: %+v", ch)
	}

	// The charter's unused_ports: close is said in the recommendation.
	// A record of another computer, or one too young, makes no finding.
	got, checks = unusedRun(t, tables, &usage.Ledger{Host: "pvebox", Since: since, At: Now, Ports: l.Ports}, nil, nil)
	if len(got) != 0 || checks["ports nobody uses"].Status != "" {
		t.Errorf("another computer's record: %v %v", got, checks)
	}
	young := *l
	young.Since = Now.Add(-10 * 24 * time.Hour)
	got, checks = unusedRun(t, tables, &young, nil, nil)
	if len(got) != 0 || checks["ports nobody uses"].Status != "skip" {
		t.Errorf("young record: %v %v", got, checks)
	}
}

// ft returns the registry halves of a time as a Windows FILETIME.
func ft(t time.Time) (string, string) {
	v := uint64(t.UnixNano()/100) + 116444736000000000
	return strconv.FormatInt(int64(int32(uint32(v>>32))), 10), strconv.FormatInt(int64(int32(uint32(v))), 10)
}

func profileLoadRows(sid, path string, load, unload time.Time) []map[string]string {
	key := `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\` + sid
	rows := []map[string]string{{"key": key, "name": "ProfileImagePath", "data": path}}
	if !load.IsZero() {
		h, l := ft(load)
		rows = append(rows, map[string]string{"key": key, "name": "LocalProfileLoadTimeHigh", "data": h}, map[string]string{"key": key, "name": "LocalProfileLoadTimeLow", "data": l})
	}
	if !unload.IsZero() {
		h, l := ft(unload)
		rows = append(rows, map[string]string{"key": key, "name": "LocalProfileUnloadTimeHigh", "data": h}, map[string]string{"key": key, "name": "LocalProfileUnloadTimeLow", "data": l})
	}
	return rows
}

func TestFileTime(t *testing.T) {
	at := time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC)
	h, l := ft(at)
	if got := fileTime(h, l); !got.Equal(at) {
		t.Errorf("fileTime = %v, want %v", got, at)
	}
	// As the registry table gives it on a real computer: a negative low half.
	if got := fileTime("31297280", "-1703117800"); got.Year() != 2026 {
		t.Errorf("real value read as %v", got)
	}
	if !fileTime("0", "0").IsZero() || !fileTime("x", "1").IsZero() {
		t.Error("nonsense read as a time")
	}
}

func TestUnusedAdmins(t *testing.T) {
	var loads []map[string]string
	loads = append(loads, profileLoadRows("S-1-5-21-1-2-3-1001", `C:\Users\alice`, Now.Add(-2*time.Hour), Now.Add(-3*24*time.Hour))...) // signed in now
	loads = append(loads, profileLoadRows("S-1-5-21-1-2-3-1002", `C:\Users\olduser`, Now.Add(-90*24*time.Hour), Now.Add(-89*24*time.Hour))...)
	loads = append(loads, profileLoadRows("S-1-5-21-1-2-3-1004", `C:\Users\svcjob`, Now.Add(-50*24*time.Hour), Now.Add(-5*24*time.Hour))...)
	tables := map[string][]map[string]string{
		"admins": {{"username": "Administrator"}, {"username": "alice"}, {"username": "olduser"}, {"username": "newbie"}, {"username": "svcjob"}},
		"users": {
			{"uid": "500", "username": "Administrator", "directory": ""},
			{"uid": "1001", "username": "alice", "directory": `C:\Users\alice`},
			{"uid": "1002", "username": "olduser", "directory": `C:\Users\olduser`},
			{"uid": "1003", "username": "newbie", "directory": ""},
			{"uid": "1004", "username": "svcjob", "directory": `C:\Users\svcjob`},
		},
		"profile_loads": loads,
	}
	got, checks := unusedRun(t, tables, nil, nil, nil)
	f, ok := got["unused/winbox/admin-olduser"]
	if !ok || f.Category != "access" || len(f.Fixes) != 1 || f.Fixes[0].Kind != "admin-remove" || f.Fixes[0].Target != "olduser" || !strings.Contains(f.Detail, "since 2026-09-02") {
		t.Errorf("olduser: %+v", f)
	}
	// alice signed in now, svcjob unloaded five days ago, the built-in
	// Administrator is never touched, and newbie never signed in but is not
	// known to have been an administrator for 30 days.
	for _, k := range []string{"alice", "svcjob", "administrator", "newbie"} {
		if _, ok := got["unused/winbox/admin-"+k]; ok {
			t.Errorf("%s has a finding", k)
		}
	}
	if ch := checks["administrators nobody uses"]; ch.Status != "fail" || !strings.Contains(ch.Note, "olduser") {
		t.Errorf("check: %+v", ch)
	}
	// The live watch's record says newbie has been an administrator for 40 days.
	l := &usage.Ledger{Host: "winbox", Admins: []usage.Admin{{Name: "newbie", First: Now.Add(-40 * 24 * time.Hour), Seen: Now}}}
	got, _ = unusedRun(t, tables, l, nil, nil)
	if f, ok := got["unused/winbox/admin-newbie"]; !ok || !strings.Contains(f.Title, "never been used") {
		t.Errorf("newbie: %+v", f)
	}

	// Nobody used any administrator account: whitehat suggests taking none away.
	tables["admins"] = []map[string]string{{"username": "olduser"}}
	got, checks = unusedRun(t, tables, nil, nil, nil)
	if len(got) != 0 || checks["administrators nobody uses"].Status != "skip" {
		t.Errorf("only unused admins: %v %+v", got, checks)
	}
}

func TestUnixAdminUse(t *testing.T) {
	boot := Now.Add(-45 * 24 * time.Hour)
	s := &snapshot.Snapshot{Host: "tux", Platform: "linux", CollectedAt: Now, Tables: map[string]snapshot.Table{
		"uptime": {Rows: []map[string]string{{"total_seconds": strconv.FormatInt(int64(Now.Sub(boot)/time.Second), 10)}}},
		"signins": {Rows: []map[string]string{
			{"username": "", "n": "40", "first": strconv.FormatInt(Now.Add(-80*24*time.Hour).Unix(), 10), "last": strconv.FormatInt(Now.Unix(), 10)},
			{"username": "alice", "n": "30", "first": "1", "last": strconv.FormatInt(Now.Add(-time.Hour).Unix(), 10)},
			{"username": "bob", "n": "2", "first": "1", "last": strconv.FormatInt(Now.Add(-60*24*time.Hour).Unix(), 10)},
		}},
		"users":  {Rows: []map[string]string{{"uid": "0", "username": "root"}, {"uid": "1000", "username": "alice"}, {"uid": "1001", "username": "bob"}, {"uid": "1002", "username": "carol"}}},
		"admins": {Rows: []map[string]string{{"username": "root"}, {"username": "alice"}, {"username": "bob"}, {"username": "carol"}}},
	}}
	b, ok := bootTime(s)
	if !ok || b.Sub(boot).Abs() > time.Second {
		t.Fatalf("boot %v", b)
	}
	got := map[string]adminUse{}
	for _, a := range unixAdminUse(s, b) {
		got[a.name] = a
	}
	if !got["root"].builtin || !got["alice"].open || got["bob"].open || got["bob"].last.IsZero() || !got["carol"].never {
		t.Errorf("%+v", got)
	}
}
