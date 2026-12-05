package drift

import "testing"

// Decoy events are a look 30 days back, so they differ from one snapshot to
// the next by themselves. The decoy check judges them; they are not changes.
func TestDecoyEventsAreNotChanges(t *testing.T) {
	prev := snap(map[string][]map[string]string{
		"decoys":        {{"kind": "file", "path": `C:\docs\bank-logins.csv`, "status": "intact"}},
		"decoy_reads":   {},
		"decoy_signins": {},
	})
	cur := snap(map[string][]map[string]string{
		"decoys":        {{"kind": "file", "path": `C:\docs\bank-logins.csv`, "status": "changed"}, {"kind": "account", "name": "svc_backup", "status": "intact"}},
		"decoy_reads":   {{"datetime": "2026-12-01T10:00:00Z", "path": `C:\docs\bank-logins.csv`, "program": `C:\Tools\grab.exe`}},
		"decoy_signins": {{"datetime": "2026-12-01T10:00:00Z", "eventid": "4625", "account": "svc_backup"}},
	})
	got, notCompared := Compare(prev, cur)
	if len(got) != 0 || len(notCompared) != 0 {
		t.Errorf("changes: %s\nnot compared: %v", lines(got), notCompared)
	}
	for _, table := range []string{"decoys", "decoy_reads", "decoy_signins"} {
		if !skipped[table] {
			t.Errorf("%s is compared", table)
		}
	}
}
