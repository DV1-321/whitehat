package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/llm"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

func TestWrite(t *testing.T) {
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	snaps, probs, _ := snapshot.LoadLatest(filepath.Join(root, "testdata", "env", "inventory"), time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))
	fd := feeds.NewStore(testutil.BuildStore(t)).Load(feeds.LoadOptions{})
	res := assess.Run(assess.Input{Charter: c, Snapshots: snaps, SnapshotProblems: probs, Feeds: fd, Now: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)})
	env := t.TempDir()
	sum := &llm.Summary{Model: "fake", Accepted: false, Reason: "model unavailable: test"}
	paths, err := Write(env, res, sum, Options{SkillDirs: []string{filepath.Join(root, "skills")}})
	if err != nil {
		t.Fatal(err)
	}
	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join(env, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	rep := read(filepath.Join("reports", filepath.Base(paths[0])))
	for _, want := range []string{
		"# Initial assessment: testlab", "It is the baseline", "nothing was changed on any host", "## Findings", "### F-001",
		"**Skill:** `debian-security-updates` (draft: review it before use)", "## Watch list", "CVE-2099-0950",
		"## What was not checked", "## Threat data used", "CC0 1.0", "## Evidence", "`kev:CVE-2099-0001`",
		"was not used: model unavailable: test",
	} {
		if !strings.Contains(rep, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	note := read(filepath.Join("knowledge", "CVE-2099-0001.md"))
	for _, want := range []string{"known_exploited: true", "epss: 0.92000", "hosts: [pvebox]", "Todd Miller Sudo", "source: kev", "license: \"CC0 1.0"} {
		if !strings.Contains(note, want) {
			t.Errorf("knowledge note lacks %q:\n%s", want, note)
		}
	}
	model := read(filepath.Join("model", "winbox.md"))
	for _, want := range []string{"Windows 11 Version 24H2 for x64-based Systems", "| 11434 | tcp | 0.0.0.0 | any | ollama.exe |", "Memory integrity (HVCI): off", "S: BitLocker protection off", "Tunnel software found: Tailscale"} {
		if !strings.Contains(model, want) {
			t.Errorf("winbox model lacks %q:\n%s", want, model)
		}
	}
	if !strings.Contains(read(filepath.Join("model", "ghost.md")), "No inventory has been collected") {
		t.Error("ghost model should say there is no inventory")
	}
	// The first report is kept as the initial assessment; the next one is an
	// ordinary report and leaves that copy alone.
	if read(filepath.Join("reports", InitialName+".md")) != rep {
		t.Error("the initial assessment copy differs from the first report")
	}
	res.GeneratedAt = res.GeneratedAt.Add(time.Hour)
	paths, err = Write(env, res, sum, Options{PDF: true})
	if err != nil {
		t.Fatal(err)
	}
	if second := read(filepath.Join("reports", filepath.Base(paths[0]))); !strings.HasPrefix(second, "# Security report: testlab") {
		t.Errorf("second report starts with %q", strings.SplitN(second, "\n", 2)[0])
	}
	if !strings.HasPrefix(read(filepath.Join("reports", filepath.Base(paths[1]))), "%PDF-1.4") || !strings.HasSuffix(paths[1], "-report.pdf") {
		t.Errorf("no PDF beside the report: %v", paths[:2])
	}
	if read(filepath.Join("reports", InitialName+".md")) != rep {
		t.Error("the initial assessment copy was overwritten")
	}
	// Only the environment folder is written to.
	entries, _ := os.ReadDir(env)
	for _, e := range entries {
		if n := e.Name(); n != "reports" && n != "model" && n != "knowledge" {
			t.Errorf("unexpected output %s", n)
		}
	}
}

// Text that comes from a host or a feed cannot become a link, an image, HTML
// or a new line in the report.
func TestUntrustedTextIsEscaped(t *testing.T) {
	got := md("x ![p](https://evil.example/b.png) [fix](https://evil.example) <img src=x>\n### F-000")
	for _, bad := range []string{"[p]", "[fix]", "<img", "://", "\n"} {
		if strings.Contains(got, bad) {
			t.Errorf("md left %q in %q", bad, got)
		}
	}
	if got := mdBlock("a [x](y)\n- b"); got != "a \\[x\\](y)\n- b" {
		t.Errorf("mdBlock = %q", got)
	}
	if got := cell("a|b [c]"); got != `a\|b \[c\]` {
		t.Errorf("cell = %q", got)
	}

	res := &assess.Result{
		Environment: "t", GeneratedAt: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Charter:  &charter.Charter{},
		Evidence: map[string]assess.Evidence{},
		Findings: []assess.Finding{{ID: "F-001", Severity: "high", Host: "h", Title: "t [a](b)",
			Detail: "- 1/tcp (process x ![p](https://evil.example/b.png))", Recommendation: "r"}},
		Notes: map[string]*assess.CVENote{"../../escape": {CVE: "../../escape"}},
	}
	env := t.TempDir()
	sum := &llm.Summary{Model: "m", Accepted: true, Text: "fine [F-001]."}
	if _, err := Write(env, res, sum, Options{}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Join(env, "reports"))
	var report string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "-report.md") {
			b, _ := os.ReadFile(filepath.Join(env, "reports", e.Name()))
			report = string(b)
		}
	}
	if strings.Contains(report, "![p](") || strings.Contains(report, "https://evil") {
		t.Errorf("report carries a live image or link:\n%s", report)
	}
	// The computed summary comes first; the model's text is labelled as wording.
	i, j := strings.Index(report, "1 findings:"), strings.Index(report, "In plain English")
	if i < 0 || j < 0 || i > j {
		t.Errorf("summary order wrong (computed at %d, model at %d)", i, j)
	}
	// An identifier that is not a CVE or advisory ID never becomes a file.
	if kn, _ := os.ReadDir(filepath.Join(env, "knowledge")); len(kn) != 0 {
		t.Errorf("knowledge folder has %d files", len(kn))
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(env), "escape.md")); err == nil {
		t.Error("a note was written outside the environment folder")
	}
}

// An assessment made in the same minute as another one does not write over
// it: undoing a fix reads the one that found what was fixed.
func TestWriteSameMinute(t *testing.T) {
	root := testutil.Root()
	c, err := charter.Load(filepath.Join(root, "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	env := t.TempDir()
	at := time.Date(2026, 12, 2, 12, 0, 5, 0, time.UTC)
	for i := 0; i < 3; i++ {
		res := assess.Run(assess.Input{Charter: c, Feeds: feeds.NewStore(testutil.BuildStore(t)).Load(feeds.LoadOptions{}), Now: at.Add(time.Duration(i) * 10 * time.Second)})
		if _, err := Write(env, res, nil, Options{}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"2026-12-02T1200Z", "2026-12-02T1201Z", "2026-12-02T1202Z"} {
		for _, end := range []string{"-findings.json", "-report.md"} {
			if _, err := os.Stat(filepath.Join(env, "reports", name+end)); err != nil {
				t.Error(err)
			}
		}
	}
	runs, unread := loadRuns(env, at.Add(time.Hour))
	if len(runs) != 3 || len(unread) != 0 || !runs[2].At.Equal(at.Add(20*time.Second)) || runs[2].file != "2026-12-02T1202Z-findings.json" {
		t.Errorf("runs: %d, unread %v", len(runs), unread)
	}
}
