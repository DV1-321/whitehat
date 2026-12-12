package remediate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A host's record of acting alone travels as rows of its inventory and is
// read back as that host's word: unknown controls, unreadable times and
// impossible counts are dropped, and a row cannot name another host.
func TestRows(t *testing.T) {
	dir := t.TempDir()
	since := time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)
	log := `{"at":"2026-12-02T10:00:00Z","control":"firewall-on","host":"there","action":"fix","outcome":"fixed","detail":"was: off","mode":"unattended"}
{"at":"2026-12-02T12:00:00Z","control":"firewall-on","host":"there","action":"fix","outcome":"fixed","detail":"was: off again","mode":"unattended"}
{"at":"2026-12-02T12:00:00Z","control":"smb1-off","host":"there","action":"fix","outcome":"fixed","detail":"asked for","mode":"asked"}
{"at":"2026-10-01T12:00:00Z","control":"uac-on","host":"there","action":"fix","outcome":"fixed","detail":"long ago","mode":"unattended"}
`
	os.WriteFile(filepath.Join(dir, LogName), []byte(log), 0o640)
	if err := SaveRun(dir, "there", time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC), []Result{{State: "fixed"}, {State: "ok"}}); err != nil {
		t.Fatal(err)
	}

	rows := Rows(dir, true, since)
	if len(rows) != 4 || rows[0]["kind"] != "state" || rows[0]["allowed"] != "1" || rows[1]["kind"] != "run" {
		t.Fatalf("rows: %v", rows)
	}
	got := FromRows("filed-as", rows, since)
	if !got.Allowed || !got.HasRun || got.Run.Checked != 2 || got.Run.Fixed != 1 || got.Run.Host != "filed-as" {
		t.Errorf("run: %+v", got)
	}
	if len(got.Acts) != 2 || !got.Acts[0].Again || got.Acts[1].Again || got.Acts[0].Detail != "was: off again" || got.Acts[0].Host != "filed-as" {
		t.Errorf("acts: %+v", got.Acts)
	}
	if r := Rows(t.TempDir(), false, since); len(r) != 1 || r[0]["allowed"] != "0" {
		t.Errorf("an empty folder: %v", r)
	}

	// What a host that lies could send.
	hostile := []map[string]string{
		{"kind": "state", "allowed": "yes"},
		{"kind": "run", "at": "2026-12-02T12:00:00Z", "checked": "999", "fixed": "0", "left": "0", "failed": "0"},
		{"kind": "run", "at": "yesterday", "checked": "5", "fixed": "0", "left": "0", "failed": "0"},
		{"kind": "act", "at": "2026-12-02T12:00:00Z", "control": "env-acl", "outcome": "fixed", "detail": "never done alone"},
		{"kind": "act", "at": "2026-12-02T12:00:00Z", "control": "format-disk", "outcome": "fixed"},
		{"kind": "act", "at": "2026-12-02T12:00:00Z", "control": "uac-on", "outcome": "celebrated"},
		{"kind": "act", "at": "never", "control": "uac-on", "outcome": "fixed"},
		{"kind": "act", "at": "2026-12-02T12:00:00Z", "control": "uac-on", "outcome": "fixed", "host": "elsewhere", "detail": "line one\nline two " + strings.Repeat("x", 900)},
		{"kind": "order", "run": "this"},
	}
	got = FromRows("liar", hostile, since)
	if got.Allowed || got.HasRun || len(got.Acts) != 1 {
		t.Fatalf("hostile rows: %+v", got)
	}
	if a := got.Acts[0]; a.Host != "liar" || a.Control.ID != "uac-on" || strings.Contains(a.Detail, "\n") || len(a.Detail) > 310 {
		t.Errorf("the one row that stands: %+v", a)
	}
	// What the owner may add there (an updater, a switch that is off) is that
	// host's word too, and stands.
	if a := FromRows("there", []map[string]string{{"kind": "act", "at": "2026-12-02T12:00:00Z", "control": "choco-updates", "outcome": "fixed", "detail": "was: 2 packages"}}, since).Acts; len(a) != 1 || a[0].Control.ID != "choco-updates" {
		t.Errorf("an updater's run from another host: %+v", a)
	}
	many := []map[string]string{}
	for i := 0; i < 5000; i++ {
		many = append(many, map[string]string{"kind": "act", "at": "2026-12-02T12:00:00Z", "control": "uac-on", "outcome": "failed"})
	}
	if n := len(FromRows("loud", many, since).Acts); n != remoteActs {
		t.Errorf("a flood of rows: %d kept", n)
	}
}
