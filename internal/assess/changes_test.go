package assess

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

func runWithHistory(t *testing.T, change func(latest, previous map[string]*snapshot.Snapshot)) *Result {
	t.Helper()
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	hist, problems, err := snapshot.LoadHistory(filepath.Join(root, "testdata", "env", "inventory"), Now)
	if err != nil {
		t.Fatal(err)
	}
	latest, previous := snapshot.Newest(hist)
	if change != nil {
		change(latest, previous)
	}
	return Run(Input{Charter: c, Snapshots: latest, Previous: previous, SnapshotProblems: problems, Feeds: fixtureFeeds(t), Now: Now})
}

// The lab has two snapshots of pvebox and one of winbox. Changes that are how
// an intruder keeps access become findings; everything else is only recorded.
func TestChangesBetweenSnapshots(t *testing.T) {
	r := runWithHistory(t, func(latest, previous map[string]*snapshot.Snapshot) {
		if previous["pvebox"] == nil || previous["winbox"] != nil {
			t.Fatalf("fixture changed: previous = %v", previous)
		}
		p, s := previous["pvebox"], latest["pvebox"]
		setRows(p, "admins", []map[string]string{{"username": "alex", "groupname": "sudo"}})
		setRows(s, "admins", []map[string]string{{"username": "alex", "groupname": "sudo"}, {"username": "mallory", "groupname": "sudo"}})
		setRows(p, "users", []map[string]string{{"username": "alex", "uid": "1000"}})
		setRows(s, "users", []map[string]string{{"username": "alex", "uid": "1000"}, {"username": "mallory", "uid": "1001"}})
		setRows(p, "authorized_keys", nil)
		setRows(s, "authorized_keys", []map[string]string{{"username": "root", "key": "SHA256:abc", "key_file": "/root/.ssh/authorized_keys"}})
	})
	a := find(t, r, "change/pvebox/admins")
	if a.Severity != "high" || !strings.Contains(a.Detail, "mallory / sudo") || strings.Contains(a.Detail, "alex") { // medium, raised on a critical host
		t.Errorf("admins finding: %s\n%s", a.Severity, a.Detail)
	}
	if u := find(t, r, "change/pvebox/users"); u.Severity != "medium" {
		t.Errorf("users severity = %s", u.Severity)
	}
	if k := find(t, r, "change/pvebox/ssh-keys"); !strings.Contains(k.Detail, "SHA256:abc") {
		t.Errorf("ssh key detail = %q", k.Detail)
	}
	absent(t, r, "change/pvebox/hardware")
	for _, id := range a.Evidence {
		if _, ok := r.Evidence[id]; !ok {
			t.Errorf("missing evidence %s", id)
		}
	}
	if !strings.Contains(strings.Join(a.Evidence, " "), "prev:pvebox:admins") {
		t.Errorf("the previous snapshot is not cited: %v", a.Evidence)
	}
	if c := checkOf(t, r, "pvebox", "changes"); c.Status != "fail" || !strings.Contains(c.Note, "new administrator") {
		t.Errorf("check = %s (%s)", c.Status, c.Note)
	}
	if c := checkOf(t, r, "winbox", "changes"); c.Status != "skip" {
		t.Errorf("winbox check = %s", c.Status)
	}
	if hc := r.Changes["pvebox"]; hc == nil || len(hc.Changes) == 0 {
		t.Error("changes were not recorded for pvebox")
	}
}

// cloneAt copies a snapshot to another time, with its own tables.
func cloneAt(s *snapshot.Snapshot, at time.Time) *snapshot.Snapshot {
	c := *s
	c.CollectedAt, c.SHA256 = at, at.String()
	c.Tables = map[string]snapshot.Table{}
	for k, v := range s.Tables {
		c.Tables[k] = v
	}
	return &c
}

// A port this computer had open on earlier days, more than a week ago, is not
// new when the same program opens it again; another program on a known port
// is, unless it only moved within Program Files or System32.
func TestListenerSeenBefore(t *testing.T) {
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	run := func(rows func(day int) []map[string]string, days ...int) *Result {
		snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
		if err != nil {
			t.Fatal(err)
		}
		s := snaps["winbox"]
		base := s.Rows("listening_ports")
		var hist []*snapshot.Snapshot
		for _, d := range days {
			e := cloneAt(s, s.CollectedAt.AddDate(0, 0, d))
			setRows(e, "listening_ports", append(append([]map[string]string{}, base...), rows(d)...))
			hist = append(hist, e)
		}
		cur, prev := hist[len(hist)-1], hist[len(hist)-2]
		snaps["winbox"] = cur
		return Run(Input{Charter: c, Snapshots: snaps, Previous: map[string]*snapshot.Snapshot{"winbox": prev},
			History: map[string][]*snapshot.Snapshot{"winbox": hist}, Feeds: fixtureFeeds(t), Now: Now})
	}
	do := func(path string) map[string]string {
		return map[string]string{"pid": "7", "port": "7680", "protocol": "6", "address": "0.0.0.0", "process": "svchost.exe", "process_path": path}
	}
	const svc = `C:\Windows\System32\svchost.exe`
	open := func(days ...int) func(int) []map[string]string {
		return func(d int) []map[string]string {
			for _, x := range days {
				if x == d {
					return []map[string]string{do(svc)}
				}
			}
			return nil
		}
	}
	// Open 10 and 9 days ago, closed yesterday, open again now.
	absent(t, run(open(-10, -9, 0), -10, -9, -1, 0), "change/winbox/listeners")
	// First seen 3 days ago: still new when it comes back.
	if f := find(t, run(open(-3, -2, 0), -3, -2, -1, 0), "change/winbox/listeners"); !strings.Contains(f.Detail, "7680/tcp") {
		t.Errorf("detail:\n%s", f.Detail)
	}
	// Back with a program from another folder.
	other := func(d int) []map[string]string {
		switch d {
		case -10, -9:
			return []map[string]string{do(svc)}
		case 0:
			return []map[string]string{do(`C:\Users\dana\AppData\Local\Temp\svchost.exe`)}
		}
		return nil
	}
	if f := find(t, run(other, -10, -9, -1, 0), "change/winbox/listeners"); !strings.Contains(f.Detail, `Temp\svchost.exe`) {
		t.Errorf("detail:\n%s", f.Detail)
	}
	// Held by another program than in the previous snapshot.
	ssh := func(path string) map[string]string {
		return map[string]string{"pid": "8", "port": "22", "protocol": "6", "address": "0.0.0.0", "process": "sshd.exe", "process_path": path}
	}
	moved := func(to string) func(int) []map[string]string {
		return func(d int) []map[string]string {
			if d == 0 {
				return []map[string]string{ssh(to)}
			}
			return []map[string]string{ssh(`C:\Windows\System32\OpenSSH\sshd.exe`)}
		}
	}
	absent(t, run(moved(`C:\Program Files\OpenSSH\sshd.exe`), -1, 0), "change/winbox/listeners")
	if f := find(t, run(moved(`C:\ProgramData\x\sshd.exe`), -1, 0), "change/winbox/listeners"); !strings.Contains(f.Detail, "another program held it") {
		t.Errorf("detail:\n%s", f.Detail)
	}
}

// A new port on Windows is reported once, however many addresses it is on,
// and a system service that only moved within the dynamic range is not.
func TestNewWindowsListener(t *testing.T) {
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	if err != nil {
		t.Fatal(err)
	}
	prevs, _, _ := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
	s, p := snaps["winbox"], prevs["winbox"]
	p.CollectedAt = s.CollectedAt.Add(-24 * 3600 * 1e9)
	base := s.Rows("listening_ports")
	setRows(p, "listening_ports", append(append([]map[string]string{}, base...),
		map[string]string{"pid": "4", "port": "49664", "protocol": "6", "address": "0.0.0.0", "process": "lsass.exe"}))
	setRows(s, "listening_ports", append(append([]map[string]string{}, base...),
		map[string]string{"pid": "9", "port": "49700", "protocol": "6", "address": "0.0.0.0", "process": "lsass.exe"},
		map[string]string{"pid": "77", "port": "8443", "protocol": "6", "address": "0.0.0.0", "process": "newthing.exe"},
		map[string]string{"pid": "78", "port": "9000", "protocol": "6", "address": "127.0.0.1", "process": "local.exe"}))
	r := Run(Input{Charter: c, Snapshots: snaps, Previous: map[string]*snapshot.Snapshot{"winbox": p}, Feeds: fixtureFeeds(t), Now: Now})
	f := find(t, r, "change/winbox/listeners")
	if !strings.Contains(f.Detail, "8443/tcp") || strings.Contains(f.Detail, "49700") || strings.Contains(f.Detail, "9000") {
		t.Errorf("listener detail:\n%s", f.Detail)
	}
	if !strings.Contains(f.Title, "1 new listening port") {
		t.Errorf("title = %q", f.Title)
	}
}
