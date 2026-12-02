package assess

import (
	"path/filepath"
	"strings"
	"testing"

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
