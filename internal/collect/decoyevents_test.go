package collect

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"whitehat/internal/decoy"
	"whitehat/internal/snapshot"
)

// The live watch enables exactly the tables of its queries, so a live query
// with a table outside the full pack's allowlist would widen what osquery may
// read. Its SQL is held to the same rule as the full pack's.
func TestLivePackStaysInsideTheAllowlist(t *testing.T) {
	for _, p := range []string{linux, windows, darwin} {
		allowed := map[string]bool{}
		for _, table := range Allowlist(p) {
			allowed[table] = true
		}
		for _, q := range LivePack(p) {
			for _, table := range q.Tables {
				if !allowed[table] {
					t.Errorf("%s: live query %s uses table %s, which is not on the allowlist", p, q.Name, table)
				}
			}
			s := strings.ToUpper(q.SQL)
			if !strings.HasPrefix(s, "SELECT ") || !strings.HasSuffix(s, ";") || strings.Count(s, ";") != 1 {
				t.Errorf("%s: live query %s is not a single SELECT statement", p, q.Name)
			}
			for _, verb := range []string{"INSERT", "UPDATE", "DELETE", "ATTACH", "PRAGMA", "CREATE", "DROP", "LOAD_EXTENSION"} {
				if strings.Contains(s, verb+" ") || strings.Contains(s, verb+"(") {
					t.Errorf("%s: live query %s uses %s", p, q.Name, verb)
				}
			}
		}
	}
	// The table every live Windows event query uses was on the allowlist
	// before the decoy queries; they add none.
	if got := strings.Join(Allowlist(windows), ","); !strings.Contains(got, "windows_eventlog") || strings.Contains(got, "windows_events") {
		t.Errorf("windows allowlist = %s", got)
	}
}

func TestDecoyQueries(t *testing.T) {
	byName := map[string]Query{}
	for _, q := range append(PackFor(windows), LivePack(windows)...) {
		byName[q.Name] = q
	}
	for name, window := range map[string]string{"decoy_reads": days30, "live_decoy_reads": min30, "decoy_signins": days30, "live_decoy_signins": min30} {
		q, ok := byName[name]
		if !ok {
			t.Fatalf("no query %s", name)
		}
		for _, want := range []string{"FROM windows_eventlog", "channel = 'Security'", "timestamp = '" + window + "'", fmt.Sprintf(" LIMIT %d;", DecoyEventLimit), "data LIKE '%"} {
			if !strings.Contains(q.SQL, want) {
				t.Errorf("%s lacks %q:\n%s", name, want, q.SQL)
			}
		}
		if q.Post == "" || strings.Join(q.Tables, ",") != "windows_eventlog" || strings.Join(q.Platforms, ",") != windows {
			t.Errorf("%s: %+v", name, q)
		}
	}
	reads, signins := byName["decoy_reads"].SQL, byName["decoy_signins"].SQL
	if !strings.Contains(reads, "eventid IN (4663)") || !strings.Contains(signins, "eventid IN (4624,4625,4648,4722,4724,4738)") {
		t.Errorf("event numbers:\n%s\n%s", reads, signins)
	}
	// Every compiled-in name is in its query, and none could end the quoted
	// text it sits in.
	for _, n := range decoy.FileNames() {
		if !strings.Contains(reads, "'%"+n+"%'") || !likeName.MatchString(n) {
			t.Errorf("file name %q", n)
		}
	}
	for _, n := range decoy.AccountNames {
		if !strings.Contains(signins, "'%"+n+"%'") || !likeName.MatchString(n) {
			t.Errorf("account name %q", n)
		}
	}
	if n := strings.Count(reads+signins, "'"); n != 2*(2+len(decoy.FileNames()))+2*(2+len(decoy.AccountNames)) {
		t.Errorf("%d quotes in the two queries", n)
	}
	defer func() {
		if recover() == nil {
			t.Error("a name with a quote was put in a query")
		}
	}()
	likeAny([]string{"x' OR 1=1 --"})
}

func event(id, when string, data map[string]any) map[string]string {
	b, _ := json.Marshal(map[string]any{"EventData": data})
	return map[string]string{"eventid": id, "datetime": when, "data": string(b)}
}

func noRawData(t *testing.T, tab snapshot.Table) {
	t.Helper()
	b, _ := json.Marshal(tab.Rows)
	for _, never := range []string{"EventData", "ObjectName", "TargetUserName", "SubjectUserName", "quinn", "WorkstationName", "DESK-7"} {
		if strings.Contains(string(b), never) {
			t.Errorf("the kept rows hold %q: %s", never, b)
		}
	}
	for _, row := range tab.Rows {
		if _, ok := row["data"]; ok {
			t.Errorf("a kept row has the data column: %v", row)
		}
	}
}

func TestKeepDecoyReads(t *testing.T) {
	recs := []decoy.Record{
		{Path: `C:\Users\dana\Documents\passwords-backup.txt`},
		{Kind: decoy.KindFile, Path: `C:\Users\dana\Documents\bank-logins.csv`},
		{Kind: decoy.KindAccount, Name: "svc_backup"},
	}
	read := func(path string, more map[string]any) map[string]string {
		d := map[string]any{"ObjectName": path, "ProcessName": `C:\Tools\grab.exe`, "ProcessId": "0x1a2c", "AccessMask": "0x1",
			"SubjectUserSid": "S-1-5-21-1111111111-2222222222-3333333333-1001", "SubjectUserName": "quinn", "HandleId": "0x5d0"}
		for k, v := range more {
			d[k] = v
		}
		return event("4663", "2026-12-04T10:11:12.1234567Z", d)
	}
	raw := []map[string]string{
		read(`c:\users\DANA\documents\PASSWORDS-backup.txt`, nil),                            // the recorded file, in other letters
		read(`C:\Users\dana\Downloads\passwords-backup.txt`, nil),                            // the same name elsewhere: not a decoy
		read(`C:\Users\dana\Documents\bank-logins.csv.bak`, nil),                             // only starts like one
		read(`\\fileserver\share\bank-logins.csv`, nil),                                      // not recorded
		read(`C:\Users\dana\Documents\bank-logins.csv`, map[string]any{"ProcessId": 6700.0}), // a number, not text
		read(`C:\Users\dana\Documents\bank-logins.csv`, map[string]any{"ProcessName": "C:\\x\x1b[2J.exe", "AccessMask": "0x1; drop", "SubjectUserSid": "dana", "ProcessId": "many"}),
		{"eventid": "4663", "datetime": "2026-12-04T10:00:00Z", "data": `not json passwords-backup.txt`},
		{"eventid": "4656", "datetime": "2026-12-04T10:00:00Z", "data": read(`C:\Users\dana\Documents\bank-logins.csv`, nil)["data"]},
	}
	got := keepDecoyEvents(snapshot.Table{Rows: raw}, postDecoyReads, recs)
	if len(got.Rows) != 3 {
		t.Fatalf("kept %d rows: %v", len(got.Rows), got.Rows)
	}
	noRawData(t, got)
	want := map[string]string{"datetime": "2026-12-04T10:11:12.1234567Z", "path": `C:\Users\dana\Documents\passwords-backup.txt`, "program": `C:\Tools\grab.exe`,
		"pid": "0x1a2c", "access": "0x1", "sid": "S-1-5-21-1111111111-2222222222-3333333333-1001"}
	if fmt.Sprint(got.Rows[0]) != fmt.Sprint(want) {
		t.Errorf("row 0 = %v\n  want  %v", got.Rows[0], want)
	}
	if got.Rows[1]["pid"] != "6700" {
		t.Errorf("row 1 = %v", got.Rows[1])
	}
	// Fields that do not have the shape of what they should be are emptied.
	if r := got.Rows[2]; r["access"] != "" || r["sid"] != "" || r["pid"] != "" || strings.ContainsRune(r["program"], 0x1b) || len(r) != 6 {
		t.Errorf("row 2 = %v", r)
	}
	if len(got.Redacted) != 1 || got.Redacted[0] != "data:decoy-reads" {
		t.Errorf("redacted = %v", got.Redacted)
	}

	// No file recorded: nothing is kept, whatever the query returned, and the
	// collector does not run the query at all.
	only := []decoy.Record{{Kind: decoy.KindAccount, Name: "svc_backup"}}
	if got := keepDecoyEvents(snapshot.Table{Rows: raw}, postDecoyReads, only); len(got.Rows) != 0 || got.Rows == nil {
		t.Errorf("without a file: %v", got.Rows)
	}
	if decoyAsked(postDecoyReads, only) || !decoyAsked(postDecoyReads, recs) || decoyAsked(postDecoyReads, nil) {
		t.Error("decoyAsked for reads")
	}
	if n := decoyNotAsked(Query{SQL: "SELECT 1;"}); n.Rows == nil || len(n.Rows) != 0 || n.Error != "" || n.QuerySHA == "" {
		t.Errorf("not asked: %+v", n)
	}
	// A query that failed keeps its error and no rows.
	if got := keepDecoyEvents(snapshot.Table{Error: "access denied", Rows: raw}, postDecoyReads, recs); got.Error == "" || len(got.Rows) != 0 {
		t.Errorf("failed query: %+v", got)
	}
}

func TestKeepDecoySignIns(t *testing.T) {
	created := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	recs := []decoy.Record{{Path: `C:\docs\bank-logins.csv`}, {Kind: decoy.KindAccount, Name: "svc_backup", Planted: created}}
	signin := func(id, when, user string, more map[string]any) map[string]string {
		d := map[string]any{"TargetUserName": user, "TargetDomainName": "DESK-7", "WorkstationName": "DESK-7", "SubjectUserName": "quinn",
			"IpAddress": "192.0.2.7", "LogonType": "3", "Status": "0xc000006e", "SubStatus": "0xc0000072"}
		for k, v := range more {
			d[k] = v
		}
		return event(id, when, d)
	}
	later := "2026-12-03T22:10:00.5000000Z"
	raw := []map[string]string{
		signin("4625", later, "SVC_Backup", nil),                                                   // the decoy, in other letters
		signin("4625", later, "dana", map[string]any{"WorkstationName": "svc_backup"}),             // another account; the name only appears elsewhere
		signin("4625", later, "svc_backup2", nil),                                                  // only starts like it
		signin("4625", later, "sqladmin", nil),                                                     // a decoy name, but not this computer's
		signin("4624", later, "svc_backup", map[string]any{"IpAddress": "::ffff:198.51.100.9"}),    // signed in
		signin("4625", later, "svc_backup", map[string]any{"IpAddress": "-", "LogonType": "3; x"}), // no address
		signin("4625", later, "svc_backup", map[string]any{"IpAddress": "192.0.2.7'; whoami", "SubStatus": "x"}),
		signin("4738", "2026-12-01T09:00:01.0000000Z", "svc_backup", nil), // whitehat creating it
		signin("4722", later, "svc_backup", nil),                          // enabled later
		signin("4720", later, "svc_backup", nil),                          // not an event that is read
	}
	got := keepDecoyEvents(snapshot.Table{Rows: raw}, postDecoySignIns, recs)
	if len(got.Rows) != 5 {
		t.Fatalf("kept %d rows: %v", len(got.Rows), got.Rows)
	}
	noRawData(t, got)
	want := map[string]string{"datetime": later, "eventid": "4625", "account": "svc_backup", "source": "192.0.2.7", "logon_type": "3", "status": "0xc000006e", "sub_status": "0xc0000072"}
	if fmt.Sprint(got.Rows[0]) != fmt.Sprint(want) {
		t.Errorf("row 0 = %v\n  want  %v", got.Rows[0], want)
	}
	if r := got.Rows[1]; r["eventid"] != "4624" || r["source"] != "198.51.100.9" {
		t.Errorf("row 1 = %v", r)
	}
	if r := got.Rows[2]; r["source"] != "" || r["logon_type"] != "" {
		t.Errorf("row 2 = %v", r)
	}
	if r := got.Rows[3]; r["source"] != "" || r["sub_status"] != "" || len(r) != 7 {
		t.Errorf("row 3 = %v", r)
	}
	if got.Rows[4]["eventid"] != "4722" {
		t.Errorf("row 4 = %v", got.Rows[4])
	}
	// No account recorded: nothing is kept.
	files := recs[:1]
	if got := keepDecoyEvents(snapshot.Table{Rows: raw}, postDecoySignIns, files); len(got.Rows) != 0 {
		t.Errorf("without an account: %v", got.Rows)
	}
	if decoyAsked(postDecoySignIns, files) || !decoyAsked(postDecoySignIns, recs) {
		t.Error("decoyAsked for sign-ins")
	}
}

// A full answer may have left older events out; the table says so, also when
// none of the events was about a decoy of this computer.
func TestDecoyLimitMarker(t *testing.T) {
	recs := []decoy.Record{{Path: `C:\docs\bank-logins.csv`}}
	var raw []map[string]string
	for i := 0; i < DecoyEventLimit; i++ {
		raw = append(raw, event("4663", "2026-12-04T10:00:00Z", map[string]any{"ObjectName": `C:\elsewhere\bank-logins.csv`}))
	}
	got := keepDecoyEvents(snapshot.Table{Rows: raw}, postDecoyReads, recs)
	if len(got.Rows) != 1 || got.Rows[0]["marker"] != "limit" || got.Rows[0]["n"] != fmt.Sprint(DecoyEventLimit) {
		t.Errorf("full answer: %v", got.Rows)
	}
	if got := keepDecoyEvents(snapshot.Table{Rows: raw[1:]}, postDecoyReads, recs); len(got.Rows) != 0 {
		t.Errorf("one short of the limit: %v", got.Rows)
	}
}
