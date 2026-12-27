package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/remediate"
)

// A finding's fix that whitehat made by itself is shown as fixed, with the
// command that undoes it, also when it is one of whitehat's own code (a port
// closed under unused_ports: close); never as a protection switched back on.
func TestAloneFindingFixesOnThePage(t *testing.T) {
	now := time.Date(2026, 12, 2, 3, 0, 0, 0, time.UTC)
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| here | windows | high |\n\n"+
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | safe |\n| finding_fixes | alone |\n"), 0o640)
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T0100Z-findings.json"),
		[]byte(`{"environment":"lab","generated_at":"2026-12-02T01:00:00Z","findings":[]}`), 0o640)
	log := `{"at":"2026-12-02T02:00:00Z","control":"service-disable","target":"OddSvc","host":"here","action":"fix","outcome":"fixed","detail":"was: Auto","mode":"unattended","finding":"events/here/odd"}
{"at":"2026-12-02T02:10:00Z","control":"port-close","target":"tcp/8081","host":"here","action":"fix","outcome":"fixed","detail":"rule added","mode":"unattended","finding":"unused/here/port-tcp-8081"}
{"at":"2026-12-02T02:20:00Z","control":"service-disable","target":"OldSvc","host":"here","action":"fix","outcome":"fixed","detail":"was: Auto","mode":"unattended"}
{"at":"2026-12-02T02:30:00Z","control":"port-close","target":"tcp/99999","host":"here","action":"fix","outcome":"fixed","mode":"unattended"}
`
	os.WriteFile(filepath.Join(env, "remediation-log.jsonl"), []byte(log), 0o640)
	b, err := DashboardHTML(env, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := string(b)
	// By the name of the fix, which also finds one whose finding is gone, or
	// that an older log names no finding for.
	undo := func(kind, target string) string {
		return "whitehat fix -env &lt;this folder&gt; -undo -id " + remediate.Made{Host: "here", Kind: kind, Target: target}.ID()
	}
	for _, want := range []string{"Disable the service OddSvc", "Close tcp/8081 to other computers",
		undo("service-disable", "OddSvc"), undo("port-close", "tcp/8081"), undo("service-disable", "OldSvc"), "Did the fixes hold?"} {
		if !strings.Contains(p, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(p, "switched back on") || strings.Contains(p, "whitehat will not switch this off again") || strings.Contains(p, "tcp/99999") {
		t.Error("a finding's fix is shown as a protection switched back on, or a target whitehat cannot name is shown")
	}
	if n := strings.Count(p, `<span class="pill good">fixed</span>`); n != 3 {
		t.Errorf("%d fixes shown as fixed, want 3", n)
	}
	if n := strings.Count(p, "Close tcp/8081 to other computers"); n < 2 {
		t.Errorf("the closed port is not in both lists (%d)", n)
	}
}
