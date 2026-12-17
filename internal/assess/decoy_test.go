package assess

import (
	"strings"
	"testing"

	"whitehat/internal/snapshot"
)

func TestKnownScanner(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25010.11-0\MsMpEng.exe`:     true,
		`c:\program files\windows defender\MSMPENG.EXE`:                                      true,
		`C:\Windows\System32\SearchProtocolHost.exe`:                                         true,
		`C:\Windows\System32\SearchIndexer.exe`:                                              true,
		`C:\Users\dana\AppData\Local\Temp\MsMpEng.exe`:                                       false,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe`:                     false,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\..\..\..\x\MsMpEng.exe`:          false,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\sub\MsMpEng.exe`:            false,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25010.11-0\MsMpEng.exe.exe`: false,
		`D:\Windows\System32\SearchIndexer.exe`:                                              false,
		`C:\Program Files\Malwarebytes\Anti-Malware\MBAMService.exe`:                         true,
		`c:\program files\malwarebytes\anti-malware\mbamservice.exe`:                         true,
		`C:\Program Files\Malwarebytes\Anti-Malware\Malwarebytes.exe`:                        false,
		`C:\Program Files\Malwarebytes\MBAMService.exe`:                                      false,
		`C:\Program Files\Malwarebytes\Anti-Malware\x\MBAMService.exe`:                       false,
		`C:\Program Files\Malwarebytes\Anti-Malware\..\..\..\x\MBAMService.exe`:              false,
		`C:\Program Files (x86)\Malwarebytes\Anti-Malware\MBAMService.exe`:                   false,
		`C:\Users\dana\AppData\Local\Temp\MBAMService.exe`:                                   false,
		`C:\Windows\System32\notepad.exe`:                                                    false,
		`SearchIndexer.exe`:                                                                  false,
		``:                                                                                   false,
	} {
		if got := KnownScanner(p); got != want {
			t.Errorf("KnownScanner(%q) = %v, want %v", p, got, want)
		}
	}
}

const (
	bankFile = `C:\Users\dana\Documents\bank-logins.csv`
	passFile = `C:\Users\dana\Documents\passwords-backup.txt`
	grabber  = `C:\Tools\grab.exe`
	syncer   = `C:\Program Files\Sync\sync.exe`
	scanner  = `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25010.11-0\MsMpEng.exe`
	malware  = `C:\Program Files\Malwarebytes\Anti-Malware\MBAMService.exe`
	sid      = "S-1-5-21-1111111111-2222222222-3333333333-1001"
	when1    = "2026-11-20T08:00:00.0000000Z"
	when2    = "2026-11-22T21:30:00.0000000Z"
)

func decoyRows(audited string, account bool) []map[string]string {
	rows := []map[string]string{
		{"kind": "file", "path": bankFile, "status": "intact", "audited": audited},
		{"kind": "file", "path": passFile, "status": "intact", "audited": audited},
	}
	if account {
		rows = append(rows, map[string]string{"kind": "account", "name": "svc_backup", "status": "intact"},
			map[string]string{"kind": "audit-policy", "status": "intact", "switched_on": "true"})
	}
	return rows
}

func TestDecoyReads(t *testing.T) {
	read := func(path, program, at string) map[string]string {
		return map[string]string{"datetime": at, "path": path, "program": program, "pid": "0x1a2c", "access": "0x1", "sid": sid}
	}
	r := runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) {
		s := latest["winbox"]
		for _, w := range s.Warnings {
			if strings.HasPrefix(w, "not-elevated") {
				t.Fatal("fixture changed: winbox was collected without administrator rights")
			}
		}
		setRows(s, "decoys", decoyRows("true", true))
		setRows(s, "decoy_reads", []map[string]string{
			read(bankFile, grabber, when1), read(bankFile, grabber, when2), read(bankFile, syncer, when1), read(passFile, scanner, when2), read(passFile, malware, when2),
			{"marker": "limit", "n": "200"},
		})
		setRows(s, "decoy_signins", []map[string]string{})
	})
	f := find(t, r, "decoy/winbox/read")
	if f.Severity != "high" || f.Category != "decoy" || !strings.Contains(f.Title, "1 decoy file was read on winbox") {
		t.Errorf("finding: %s %s %q", f.Severity, f.Category, f.Title)
	}
	// One line for each file and program, so an answer for one reader does
	// not speak for another. The virus scanners are left out.
	if got := strings.Join(f.Substance, "|"); got != bankFile+" read by "+syncer+"|"+bankFile+" read by "+grabber {
		t.Errorf("substance = %s", got)
	}
	if !strings.Contains(f.Detail, "grab.exe: 2 times, last on 2026-11-22, as account "+sid) || strings.Contains(f.Detail, "passwords-backup") || !strings.Contains(f.Detail, "left out: 2") {
		t.Errorf("detail:\n%s", f.Detail)
	}
	if f.Facts["reads"] != "3" || len(f.Evidence) != 2 {
		t.Errorf("facts %v evidence %v", f.Facts, f.Evidence)
	}
	if c := checkOf(t, r, "winbox", "decoy reads"); c.Status != "fail" || !strings.Contains(c.Note, "3 reads") || !strings.Contains(c.Note, "older ones were not looked at") {
		t.Errorf("check = %s (%s)", c.Status, c.Note)
	}
	if c := checkOf(t, r, "winbox", "decoy sign-ins"); c.Status != "pass" || !strings.Contains(c.Note, "svc_backup") {
		t.Errorf("sign-in check = %s (%s)", c.Status, c.Note)
	}
	if c := checkOf(t, r, "winbox", "decoys"); c.Status != "pass" || !strings.Contains(c.Note, "2 decoy files are as planted") {
		t.Errorf("decoys check = %s (%s)", c.Status, c.Note)
	}
	absent(t, r, "decoy/winbox/signin")
	absent(t, r, "decoy/winbox/touched")

	// Only the scanner read them: no finding, and the check says how many.
	r = runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) {
		setRows(latest["winbox"], "decoys", decoyRows("true", false))
		setRows(latest["winbox"], "decoy_reads", []map[string]string{read(passFile, scanner, when2), read(bankFile, `C:\Windows\System32\SearchProtocolHost.exe`, when2), read(bankFile, malware, when2)})
	})
	absent(t, r, "decoy/winbox/read")
	if c := checkOf(t, r, "winbox", "decoy reads"); c.Status != "pass" || !strings.Contains(c.Note, "no read of 2 audited decoy files") || !strings.Contains(c.Note, "3 reads by a virus scanner") {
		t.Errorf("check = %s (%s)", c.Status, c.Note)
	}
	for _, c := range r.Checks {
		if c.Host == "winbox" && c.Name == "decoy sign-ins" {
			t.Errorf("a sign-in check without a decoy account: %+v", c)
		}
	}
}

// "Not read" is said, never "none", when the reads could not have been seen.
func TestDecoyReadsNotRead(t *testing.T) {
	cases := map[string]struct {
		change func(s *snapshot.Snapshot)
		want   string
	}{
		"auditing never switched on": {func(s *snapshot.Snapshot) {
			setRows(s, "decoys", decoyRows("false", true))
			setRows(s, "decoy_reads", []map[string]string{})
			setRows(s, "decoy_signins", []map[string]string{})
		}, "never asked to log reads"},
		"an older list without the field": {func(s *snapshot.Snapshot) {
			setRows(s, "decoys", []map[string]string{{"path": bankFile, "status": "intact"}})
			setRows(s, "decoy_reads", []map[string]string{})
		}, "never asked to log reads"},
		"no administrator rights": {func(s *snapshot.Snapshot) {
			s.Warnings = append(s.Warnings, "not-elevated: the collector ran without administrator/root rights")
			setRows(s, "decoys", decoyRows("true", true))
			setRows(s, "decoy_reads", []map[string]string{})
			setRows(s, "decoy_signins", []map[string]string{})
		}, "without administrator rights"},
		"an older collector": {func(s *snapshot.Snapshot) {
			setRows(s, "decoys", decoyRows("true", true))
		}, "collect again"},
		"the query failed": {func(s *snapshot.Snapshot) {
			setRows(s, "decoys", decoyRows("true", true))
			s.Tables["decoy_reads"] = snapshot.Table{Error: "access denied"}
			s.Tables["decoy_signins"] = snapshot.Table{Error: "access denied"}
		}, "access denied"},
	}
	for name, c := range cases {
		r := runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) { c.change(latest["winbox"]) })
		absent(t, r, "decoy/winbox/read")
		absent(t, r, "decoy/winbox/signin")
		if got := checkOf(t, r, "winbox", "decoy reads"); got.Status != "skip" || !strings.HasPrefix(got.Note, "not read: ") || !strings.Contains(got.Note, c.want) {
			t.Errorf("%s: reads check = %s (%s)", name, got.Status, got.Note)
		}
		if name == "auditing never switched on" || name == "an older list without the field" {
			continue // sign-ins need no audit entry
		}
		if got := checkOf(t, r, "winbox", "decoy sign-ins"); got.Status != "skip" || !strings.HasPrefix(got.Note, "not read: ") {
			t.Errorf("%s: sign-ins check = %s (%s)", name, got.Status, got.Note)
		}
	}
	// Linux: a planted file is checked for changes; reads are not seen there.
	r := runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) {
		setRows(latest["pvebox"], "decoys", []map[string]string{{"kind": "file", "path": "/root/bank-logins.csv", "status": "intact", "audited": "false"}})
	})
	if got := checkOf(t, r, "pvebox", "decoy reads"); got.Status != "skip" || !strings.Contains(got.Note, "only on Windows") {
		t.Errorf("linux: %s (%s)", got.Status, got.Note)
	}
	// No decoys at all: no new check.
	r = runWithHistory(t, nil)
	for _, c := range r.Checks {
		if strings.HasPrefix(c.Name, "decoy ") {
			t.Errorf("a decoy event check without decoys: %+v", c)
		}
	}
}

func TestDecoySignIns(t *testing.T) {
	ev := func(id, source, at string) map[string]string {
		return map[string]string{"datetime": at, "eventid": id, "account": "svc_backup", "source": source, "logon_type": "3", "status": "0xc000006e", "sub_status": "0xc0000072"}
	}
	run := func(rows ...map[string]string) *Result {
		return runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) {
			setRows(latest["winbox"], "decoys", decoyRows("false", true))
			setRows(latest["winbox"], "decoy_signins", rows)
		})
	}
	r := run(ev("4625", "192.0.2.7", when1), ev("4625", "192.0.2.7", when2), ev("4625", "", when2), ev("4648", "198.51.100.9", when1))
	f := find(t, r, "decoy/winbox/signin")
	if f.Severity != "high" || f.Category != "decoy" || !strings.Contains(f.Title, "tried to sign in") {
		t.Errorf("finding: %s %q", f.Severity, f.Title)
	}
	// One line for each kind of attempt and source.
	want := []string{
		"svc_backup: failed sign-in from 192.0.2.7",
		"svc_backup: failed sign-in from this computer or an address Windows did not record",
		"svc_backup: sign-in tried with a typed name and password from 198.51.100.9",
	}
	if strings.Join(f.Substance, "|") != strings.Join(want, "|") {
		t.Errorf("substance = %q", f.Substance)
	}
	if !strings.Contains(f.Detail, "from 192.0.2.7: 2 times, last on 2026-11-22") || f.Facts["events"] != "4" {
		t.Errorf("facts %v detail:\n%s", f.Facts, f.Detail)
	}
	if c := checkOf(t, r, "winbox", "decoy sign-ins"); c.Status != "fail" {
		t.Errorf("check = %s (%s)", c.Status, c.Note)
	}

	// Used, enabled, given a password or changed: critical.
	for _, id := range []string{"4624", "4722", "4724", "4738"} {
		r := run(ev("4625", "192.0.2.7", when1), ev(id, "192.0.2.7", when2))
		if f := find(t, r, "decoy/winbox/signin"); f.Severity != "critical" || !strings.Contains(f.Title, "used, enabled or changed") || len(f.Substance) != 2 {
			t.Errorf("event %s: %s %q %q", id, f.Severity, f.Title, f.Substance)
		}
	}
	// An event number that is not one of the six says nothing.
	r = run(ev("4720", "192.0.2.7", when1))
	absent(t, r, "decoy/winbox/signin")
}

// The decoy account is new by the owner's own hand: it is not reported as a
// new local account. An account that is merely called a decoy by the host,
// under a name that is not one of whitehat's, still is.
func TestDecoyAccountIsNotANewAccount(t *testing.T) {
	users := func(names ...string) []map[string]string {
		rows := []map[string]string{{"username": "alex", "uid": "1000"}}
		for _, n := range names {
			rows = append(rows, map[string]string{"username": n, "uid": "1001"})
		}
		return rows
	}
	run := func(decoyName string, names ...string) *Result {
		return runWithHistory(t, func(latest, previous map[string]*snapshot.Snapshot) {
			setRows(previous["pvebox"], "users", users())
			setRows(latest["pvebox"], "users", users(names...))
			setRows(latest["pvebox"], "decoys", []map[string]string{{"kind": "account", "name": decoyName, "status": "intact"}})
		})
	}
	absent(t, run("svc_backup", "SVC_Backup"), "change/pvebox/users")
	if f := find(t, run("svc_backup", "svc_backup", "mallory"), "change/pvebox/users"); !strings.Contains(f.Detail, "mallory") || strings.Contains(f.Detail, "svc_backup") || !strings.Contains(f.Title, "1 new local account") {
		t.Errorf("finding: %q\n%s", f.Title, f.Detail)
	}
	if f := find(t, run("mallory", "mallory"), "change/pvebox/users"); !strings.Contains(f.Detail, "mallory") {
		t.Errorf("a made-up decoy name hid an account:\n%s", f.Detail)
	}
}

// A decoy list the collector could not take for whitehat's own asks the
// person to look it over; the decoys are still checked.
func TestDecoyListReview(t *testing.T) {
	r := runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) {
		s := latest["winbox"]
		s.Warnings = append(s.Warnings, "decoy-list-untrusted: whitehat has no note of writing it")
		setRows(s, "decoys", decoyRows("false", false))
	})
	f := find(t, r, "decoy/winbox/list-review")
	if f.Severity != "medium" || !strings.Contains(f.Detail, "no note of writing it") || !strings.Contains(f.Recommendation, "press Fix this") || len(f.Evidence) != 1 {
		t.Errorf("finding: %s %q %q %v", f.Severity, f.Detail, f.Recommendation, f.Evidence)
	}
	if c := checkOf(t, r, "winbox", "decoys"); c.Status != "pass" {
		t.Errorf("decoys check = %s (%s)", c.Status, c.Note)
	}
	r = runWithHistory(t, func(latest, _ map[string]*snapshot.Snapshot) {
		setRows(latest["winbox"], "decoys", decoyRows("false", false))
	})
	absent(t, r, "decoy/winbox/list-review")
}
