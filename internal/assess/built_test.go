package assess

import (
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// A program built without a basic protection is a finding only when other
// computers can reach it; an Electron app's switch is a note, never a finding.
func TestBuiltPrograms(t *testing.T) {
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	const key = "built/winbox/unprotected"
	const old = `C:\Old\oldsrv.exe`
	run := func(address string, built []map[string]string) (*Finding, string) {
		snaps, _, err := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), Now)
		if err != nil {
			t.Fatal(err)
		}
		ports := append([]map[string]string{}, snaps["winbox"].Rows("listening_ports")...)
		ports = append(ports, map[string]string{"pid": "4242", "port": "8099", "protocol": "6", "family": "2", "address": address, "process": "oldsrv.exe", "process_path": old})
		setRows(snaps["winbox"], "listening_ports", ports)
		if built != nil {
			setRows(snaps["winbox"], "built", built)
		}
		res := Run(Input{Charter: c, Snapshots: snaps, Feeds: fixtureFeeds(t), Now: Now})
		note := ""
		for _, ch := range res.Checks {
			if ch.Host == "winbox" && ch.Name == "program build protections" {
				note = ch.Status + ": " + ch.Note
			}
		}
		for i, f := range res.Findings {
			if f.Key == key {
				return &res.Findings[i], note
			}
		}
		return nil, note
	}
	rows := []map[string]string{
		{"path": old, "format": "pe", "bits": "32", "aslr": "no", "dep": "no", "cfg": "no", "listens": "yes"},
		{"path": `C:\Apps\Chat\chat.exe`, "format": "pe", "bits": "64", "aslr": "yes", "dep": "yes", "cfg": "yes", "electron": "yes", "fuse_RunAsNode": "on"},
		{"path": `C:\Apps\gone.exe`, "error": "The system cannot find the file specified."},
	}

	f, note := run("0.0.0.0", rows)
	if f == nil {
		t.Fatalf("a reachable program without protections must be a finding; check says %q", note)
	}
	if f.Severity != "low" || !strings.Contains(f.Detail, old) || !strings.Contains(f.Detail, "same address") || !strings.Contains(f.Detail, "run as code") {
		t.Errorf("finding: %s %q", f.Severity, f.Detail)
	}
	if !strings.HasPrefix(note, "fail") || !strings.Contains(note, "chat.exe") || !strings.Contains(note, "1 could not be read") {
		t.Errorf("check: %q", note)
	}

	// The same program answering only this computer is not a finding.
	if f, note := run("127.0.0.1", rows); f != nil || !strings.HasPrefix(note, "pass") {
		t.Errorf("a program only this computer can reach became a finding (%v); check %q", f != nil, note)
	}
	// An inventory from before the collector read program files says nothing.
	if f, note := run("0.0.0.0", nil); f != nil || note != "" {
		t.Errorf("without the table there is nothing to say: %v %q", f != nil, note)
	}
}
