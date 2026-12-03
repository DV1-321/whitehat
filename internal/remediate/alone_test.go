package remediate

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A run alone touches the Safe controls and nothing else, leaves what the
// owner expects, and says when it had to fix the same thing twice in a day.
func TestAlone(t *testing.T) {
	ctx := context.Background()
	everything := func() *machine {
		m := &machine{state: map[string]string{}}
		for _, c := range Controls {
			m.state[c.ID] = "bad:wrong"
		}
		return m
	}
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	opt := Options{Target: "E", LogDir: dir, Mode: ModeAlone, Where: "here", Alone: true, Now: at,
		Leave: map[string]string{"uac-prompt": "you recorded that you expect this", "smb1-off": "not safe anyway"}}

	m := everything()
	rs := Apply(ctx, m.run, opt)
	if got := strings.Join(m.ran, ","); got != "fix firewall-on,fix firewall-inbound,fix defender-realtime,fix uac-on" {
		t.Fatalf("ran alone: %s", got)
	}
	got := states(rs)
	if len(rs) != 5 || got["uac-prompt"] != "left" || got["firewall-on"] != "fixed" {
		t.Errorf("results: %v", got)
	}
	for _, id := range []string{"smb1-off", "guest-off", "defender-signatures", "env-acl"} {
		if _, looked := got[id]; looked || m.state[id] != "bad:wrong" {
			t.Errorf("%s was looked at or changed by a run alone", id)
		}
	}
	// Naming a control does not widen the list.
	m = everything()
	named := opt
	named.Only, named.LogDir = []string{"smb1-off", "env-acl", "firewall-on"}, t.TempDir()
	Apply(ctx, m.run, named)
	if got := strings.Join(m.ran, ","); got != "fix firewall-on" {
		t.Errorf("named, alone: %s", got)
	}

	if err := SaveRun(dir, "here", at, rs); err != nil {
		t.Fatal(err)
	}
	if r, ok := LastRun(dir); !ok || r.Checked != 5 || r.Fixed != 4 || r.Left != 1 || r.Failed != 0 || r.Host != "here" {
		t.Errorf("run note: %+v %v", r, ok)
	}
	if _, ok := LastRun(t.TempDir()); ok {
		t.Error("a run is recorded where none ran")
	}

	// Two hours later the firewall is off again, and a fix asked for by a
	// person is in the log too.
	m = everything()
	for id := range m.state {
		m.state[id] = "ok"
	}
	m.state["firewall-on"], m.state["smb1-off"] = "bad:off for Public", "bad:enabled"
	asked := Options{LogDir: dir, Mode: "asked", Now: at.Add(time.Hour), Only: []string{"smb1-off"}}
	Apply(ctx, m.run, asked)
	later := opt
	later.Now = at.Add(2 * time.Hour)
	for _, r := range Apply(ctx, m.run, later) {
		if r.ID == "firewall-on" && (r.State != "fixed" || !strings.Contains(r.Detail, "already switched this back on at 2026-12-01 12:00 UTC")) {
			t.Errorf("second fix: %+v", r)
		}
	}

	acts := Alone(dir, at.Add(-time.Hour))
	if len(acts) != 5 || acts[0].Control.ID != "firewall-on" || !acts[0].Again || acts[0].Host != "here" || acts[4].Again {
		t.Fatalf("acts: %+v", acts)
	}
	for _, a := range acts {
		if !a.Control.Safe {
			t.Errorf("%s is listed as done alone", a.Control.ID)
		}
	}
	if acts = Alone(dir, at.Add(time.Hour)); len(acts) != 1 || !acts[0].Again {
		t.Errorf("acts since: %+v", acts)
	}
	// A line someone wrote into the log by hand names no control whitehat has.
	f, _ := os.OpenFile(filepath.Join(dir, LogName), os.O_APPEND|os.O_WRONLY, 0o640)
	f.WriteString(`{"at":"2026-12-01T15:00:00Z","control":"made-up","action":"fix","outcome":"fixed","mode":"unattended"}` + "\n")
	f.Close()
	if len(Alone(dir, at.Add(time.Hour))) != 1 {
		t.Error("an unknown control is listed")
	}
}

// The list whitehat may act on alone changes only when someone changes this
// test with it.
func TestSafeList(t *testing.T) {
	var ids []string
	sets := regexp.MustCompile(`^Set-(NetFirewallProfile|MpPreference|ItemProperty) `)
	for _, c := range SafeControls() {
		ids = append(ids, c.ID)
		if c.Manual || c.NeedsTarget || !sets.MatchString(c.Fix) || strings.ContainsAny(c.Fix, ";|&") {
			t.Errorf("%s is not a single switch-it-on setting", c.ID)
		}
	}
	if got := strings.Join(ids, ","); got != "firewall-on,firewall-inbound,defender-realtime,uac-on,uac-prompt" {
		t.Errorf("safe list: %s", got)
	}
}
