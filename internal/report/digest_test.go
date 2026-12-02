package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/pdf"
)

func saveRun(t *testing.T, env string, at time.Time, keys ...string) {
	t.Helper()
	r := pastRun{Environment: "lab", At: at}
	for _, k := range keys {
		r.Findings = append(r.Findings, assess.Finding{Key: k, Host: "h1", Severity: "high", Title: "Title of " + k, Recommendation: "Fix " + k})
	}
	b, _ := json.Marshal(r)
	dir := filepath.Join(env, "reports")
	os.MkdirAll(dir, 0o750)
	if err := os.WriteFile(filepath.Join(dir, at.Format("2006-01-02T1504Z")+"-findings.json"), b, 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestDigest(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if _, err := WriteDigest(env, "weekly", now, false); err == nil {
		t.Fatal("a digest with no assessments should fail")
	}
	if _, err := WriteDigest(env, "yearly", now, false); err == nil {
		t.Fatal("an unknown period was accepted")
	}
	saveRun(t, env, now.AddDate(0, 0, -20), "old/gone", "stays/a")           // before the week
	saveRun(t, env, now.AddDate(0, 0, -10), "stays/a", "fixed/b")            // baseline for the week
	saveRun(t, env, now.AddDate(0, 0, -3), "stays/a", "fixed/b", "blip/c")   // in the week
	saveRun(t, env, now.AddDate(0, 0, -1), "stays/a", "new/d|[x](http://e)") // newest
	saveRun(t, env, now.AddDate(0, 0, 2), "future/z")                        // after "now": ignored

	paths, err := WriteDigest(env, "weekly", now, true)
	if err != nil || len(paths) != 2 {
		t.Fatalf("paths = %v err = %v", paths, err)
	}
	b, _ := os.ReadFile(paths[0])
	text := string(b)
	section := func(name string) string {
		_, rest, _ := strings.Cut(text, "## "+name)
		s, _, _ := strings.Cut(rest, "\n## ")
		return s
	}
	for sec, want := range map[string][]string{
		"New in this period":      {"new/d"},
		"Resolved in this period": {"fixed/b", "blip/c"},
		"Still open":              {"stays/a", "2026-11-11"},
		"What to do first":        {"Fix stays/a"},
	} {
		for _, w := range want {
			if !strings.Contains(section(sec), w) {
				t.Errorf("%q does not mention %q:\n%s", sec, w, section(sec))
			}
		}
	}
	for _, bad := range []string{"old/gone", "future/z", "[x](http://"} {
		if strings.Contains(text, bad) {
			t.Errorf("digest contains %q", bad)
		}
	}
	if !strings.Contains(text, "1 new, 2 resolved, 1 still open") {
		t.Errorf("summary line missing:\n%s", section("Summary"))
	}
	// The monthly digest has no earlier baseline and says so.
	paths, err = WriteDigest(env, "monthly", now, false)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(paths[0]); !strings.Contains(string(b), "no assessment from before this period") {
		t.Error("monthly digest does not explain its baseline")
	}
	p, _ := os.ReadFile(filepath.Join(env, "reports", "2026-12-01-weekly.pdf"))
	if !bytes.HasPrefix(p, []byte("%PDF-1.4")) || !bytes.HasSuffix(p, []byte("%%EOF\n")) {
		t.Error("the PDF file is not a PDF")
	}
	if !bytes.Equal(p, pdf.FromMarkdown(text, "Weekly security report: lab")) {
		t.Error("the PDF is not reproducible from the Markdown")
	}
}
