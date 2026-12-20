package assess

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/badaddr"
	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

const badFeodo = `[{"ip_address":"11.2.3.4","port":443,"status":"online","malware":"QakBot"}]`

var badDrop = `{"cidr":"33.1.0.0/16","sblid":"SBL3","rir":"arin"}` + "\n" +
	`{"type":"metadata","timestamp":1797596804,"size":100,"records":1}` + "\n"

func conn(addr, proc string) map[string]string {
	return map[string]string{"protocol": "6", "remote_address": addr, "remote_port": "443", "process": proc, "process_path": `C:\Temp\` + proc}
}

// aged is a copy of s as an older inventory with its own connections.
func aged(s *snapshot.Snapshot, ago time.Duration, rows []map[string]string) *snapshot.Snapshot {
	o := *s
	o.CollectedAt = s.CollectedAt.Add(-ago)
	o.File = fmt.Sprintf("%s-older-%d.json", s.Host, int(ago.Hours()))
	o.Tables = map[string]snapshot.Table{}
	for k, v := range s.Tables {
		o.Tables[k] = v
	}
	setRows(&o, "connections", rows)
	return &o
}

func badRun(t *testing.T, lists bool, change func(s *snapshot.Snapshot) []*snapshot.Snapshot) (map[string]Finding, []Check) {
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
	s := snaps["winbox"]
	hist := map[string][]*snapshot.Snapshot{"winbox": append(change(s), s)}
	var l *badaddr.List
	if lists {
		if l, err = badaddr.Parse(strings.NewReader(badFeodo), strings.NewReader(badDrop), nil); err != nil {
			t.Fatal(err)
		}
	}
	res := Run(Input{Charter: c, Snapshots: snaps, History: hist, Feeds: fixtureFeeds(t), BadAddr: l, Now: Now})
	out := map[string]Finding{}
	for _, f := range res.Findings {
		if f.Category == "known-bad" {
			out[f.Key] = f
		}
	}
	var checks []Check
	for _, ch := range res.Checks {
		if ch.Host == "winbox" && ch.Name == "known attacker addresses" {
			checks = append(checks, ch)
		}
	}
	return out, checks
}

func TestKnownBadLooksBack(t *testing.T) {
	got, checks := badRun(t, true, func(s *snapshot.Snapshot) []*snapshot.Snapshot {
		setRows(s, "connections", []map[string]string{conn("33.1.9.200", "updater.exe"), conn("192.168.1.10", "x.exe")})
		return []*snapshot.Snapshot{
			aged(s, 5*24*time.Hour, []map[string]string{conn("11.2.3.4", "invoice.exe"), conn("8.8.8.8", "chrome.exe")}),
			aged(s, 6*24*time.Hour, []map[string]string{conn("11.2.3.4", "invoice.exe")}),
			// Older than 30 days: not searched.
			aged(s, 40*24*time.Hour, []map[string]string{conn("33.1.2.3", "old.exe")}),
		}
	})
	f, ok := got["badaddr/winbox/11.2.3.4"]
	if !ok || f.Severity != "critical" || len(f.Fixes) != 1 || f.Fixes[0] != (Fix{"block-address", "11.2.3.4"}) || !f.FixesPartial {
		t.Fatalf("Feodo address: %+v (have %v)", f, keysOf(got))
	}
	if !strings.Contains(f.Detail, "invoice.exe") || !strings.Contains(f.Detail, "in 2 inventories") || !strings.Contains(f.Detail, "QakBot") {
		t.Errorf("detail: %s", f.Detail)
	}
	hasList := false
	for _, e := range f.Evidence {
		hasList = hasList || e == "list:feodo"
	}
	if !hasList || len(f.Evidence) != 3 {
		t.Errorf("evidence: %v", f.Evidence)
	}
	if d, ok := got["badaddr/winbox/33.1.9.200"]; !ok || d.Severity != "high" || !strings.Contains(d.Detail, "33.1.0.0/16") {
		t.Errorf("DROP range: %+v", d)
	}
	if len(got) != 2 {
		t.Errorf("findings: %v", keysOf(got))
	}
	if len(checks) != 1 || checks[0].Status != "fail" || !strings.Contains(checks[0].Note, "3 inventories") {
		t.Errorf("checks: %+v", checks)
	}
}

func TestKnownBadQuietAndWithoutLists(t *testing.T) {
	quiet := func(s *snapshot.Snapshot) []*snapshot.Snapshot {
		setRows(s, "connections", []map[string]string{conn("8.8.8.8", "chrome.exe"), conn("203.0.113.9", "x.exe")})
		return nil
	}
	got, checks := badRun(t, true, quiet)
	if len(got) != 0 || len(checks) != 1 || checks[0].Status != "pass" || !strings.Contains(checks[0].Note, "feodo 1") {
		t.Errorf("quiet: %v %+v", got, checks)
	}
	got, checks = badRun(t, false, quiet)
	if len(got) != 0 || len(checks) != 1 || checks[0].Status != "skip" {
		t.Errorf("no lists: %v %+v", got, checks)
	}
	// An inventory without the connections is not searched and says nothing.
	got, checks = badRun(t, true, func(*snapshot.Snapshot) []*snapshot.Snapshot { return nil })
	if len(got) != 0 || len(checks) != 0 {
		t.Errorf("no connections table: %v %+v", got, checks)
	}
}

// A scanner from a range of hijacked networks that reached a port the host
// offers is no finding; the check's note counts it. One the host reached, and
// a botnet's server whichever way it came, are findings as before.
func TestKnownBadScanners(t *testing.T) {
	in := func(addr, port string) map[string]string {
		return map[string]string{"protocol": "6", "local_address": "192.168.1.20", "local_port": port, "remote_address": addr, "remote_port": "51000", "process": "edgeproxy.exe"}
	}
	got, checks := badRun(t, true, func(s *snapshot.Snapshot) []*snapshot.Snapshot {
		setRows(s, "listening_ports", append(append([]map[string]string{}, s.Rows("listening_ports")...),
			map[string]string{"port": "443", "protocol": "6", "address": "0.0.0.0", "process": "edgeproxy.exe"},
			map[string]string{"port": "8080", "protocol": "6", "address": "127.0.0.1", "process": "dev.exe"}))
		setRows(s, "connections", []map[string]string{
			in("33.1.9.200", "443"), in("33.1.9.201", "443"),
			in("33.1.9.202", "8080"), // a port that listens on this computer only
			in("11.2.3.4", "443"),    // a botnet's server
		})
		return nil
	})
	if _, ok := got["badaddr/winbox/33.1.9.200"]; ok {
		t.Errorf("a scanner got a finding: %v", keysOf(got))
	}
	if f, ok := got["badaddr/winbox/11.2.3.4"]; !ok || f.Severity != "critical" {
		t.Errorf("the botnet's server: %v", keysOf(got))
	}
	if _, ok := got["badaddr/winbox/33.1.9.202"]; !ok || len(got) != 2 {
		t.Errorf("findings: %v", keysOf(got))
	}
	if len(checks) != 1 || !strings.Contains(checks[0].Note, "2 addresses in ranges of hijacked networks connected to a port this host offers (443): scanners") {
		t.Errorf("checks: %+v", checks)
	}

	// Only scanners: the check passes and says so.
	got, checks = badRun(t, true, func(s *snapshot.Snapshot) []*snapshot.Snapshot {
		setRows(s, "listening_ports", []map[string]string{{"port": "443", "protocol": "6", "address": "::", "process": "edgeproxy.exe"}, {"port": "80", "protocol": "6", "address": "0.0.0.0", "process": "edgeproxy.exe"}})
		setRows(s, "connections", []map[string]string{in("33.1.9.200", "443"), in("33.1.9.200", "80")})
		return nil
	})
	if len(got) != 0 || len(checks) != 1 || checks[0].Status != "pass" || !strings.Contains(checks[0].Note, "1 address in ranges of hijacked networks connected to ports this host offers (80, 443)") {
		t.Errorf("only scanners: %v %+v", keysOf(got), checks)
	}
}
