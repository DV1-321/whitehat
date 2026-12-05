package hunt

import (
	"strings"
	"testing"

	"whitehat/internal/snapshot"
)

// A decoy read and a sign-in on the decoy account each count once, at the
// first snapshot that shows the event; the decoy account itself is not a
// "new account".
func TestDecoyReadsAndSignIns(t *testing.T) {
	const file = `C:\docs\bank-logins.csv`
	const defender = `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18-0\MsMpEng.exe`
	decoys := rows{
		{"kind": "file", "path": file, "status": "intact", "audited": "true"},
		{"kind": "account", "name": "svc_backup", "status": "intact"},
		{"kind": "audit-policy", "status": "intact", "switched_on": "true"},
	}
	read := map[string]string{"datetime": "2026-11-02T03:00:00Z", "path": file, "program": `C:\Tools\grab.exe`, "pid": "0x10"}
	scan := map[string]string{"datetime": "2026-11-02T04:00:00Z", "path": file, "program": defender, "pid": "0x20"}
	try := map[string]string{"datetime": "2026-11-03T05:00:00Z", "eventid": "4625", "account": "svc_backup", "source": "192.0.2.7"}

	d0 := base()
	d1 := with(func(t map[string]rows) {
		t["users"] = append(t["users"], map[string]string{"username": "svc_backup"})
		t["decoys"], t["decoy_reads"], t["decoy_signins"] = decoys, rows{}, rows{}
	})
	d2 := with(func(t map[string]rows) {
		t["users"], t["decoys"] = d1["users"], decoys
		t["decoy_reads"], t["decoy_signins"] = rows{read, scan, {"marker": "limit", "n": "200"}}, rows{}
	})
	d3 := with(func(t map[string]rows) {
		t["users"], t["decoys"] = d1["users"], decoys
		t["decoy_reads"], t["decoy_signins"] = rows{read, scan}, rows{try, {"eventid": "4720", "account": "svc_backup"}}
	})
	list := []*snapshot.Snapshot{snap(0, d0), snap(1, d1), snap(2, d2), snap(3, d3), snap(4, d3)}
	rep := Analyze(map[string][]*snapshot.Snapshot{"pc": list}, nil, Options{Now: day0.AddDate(0, 0, 5), Temp: temp,
		Scanner: func(p string) bool { return strings.HasSuffix(p, `\MsMpEng.exe`) }})["pc"]
	got := map[string]string{}
	for _, s := range rep.Signals {
		if _, dup := got[s.Kind]; dup {
			t.Errorf("%s reported twice", s.Kind)
		}
		got[s.Kind] = s.Detail
	}
	if len(got) != 2 || got["decoy-read"] != file+` read by C:\Tools\grab.exe` || got["decoy-signin"] != "svc_backup: event 4625 from 192.0.2.7" {
		t.Errorf("signals = %v", got)
	}
	if rep.Pattern == nil || rep.Pattern.Score != 6 || strings.Join(rep.Pattern.Kinds, ",") != "decoy-read,decoy-signin" {
		t.Errorf("pattern = %+v", rep.Pattern)
	}

	// The same account without a decoy list is a new account like any other,
	// and so is one the host calls a decoy under a name that is not whitehat's.
	plain := with(func(t map[string]rows) { t["users"] = d1["users"] })
	if rep := analyze(day0.AddDate(0, 0, 2), nil, snap(0, d0), snap(1, plain)); len(rep.Signals) != 1 || rep.Signals[0].Kind != "new-account" {
		t.Errorf("without a decoy list: %+v", rep.Signals)
	}
	faked := with(func(t map[string]rows) {
		t["users"] = append(t["users"], map[string]string{"username": "mallory"})
		t["decoys"] = rows{{"kind": "account", "name": "mallory", "status": "intact"}}
	})
	if rep := analyze(day0.AddDate(0, 0, 2), nil, snap(0, d0), snap(1, faked)); len(rep.Signals) != 1 || rep.Signals[0].Kind != "new-account" {
		t.Errorf("a made-up decoy name: %+v", rep.Signals)
	}
	for _, k := range []string{"decoy-read", "decoy-signin"} {
		if weights[k].w != 3 || weights[k].what == "" {
			t.Errorf("weight of %s = %+v", k, weights[k])
		}
	}
}
